package agent

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
)

// legal is Windows' legal notice and its automatic sign-in, as a test sets them.
type legal struct {
	caption, text string
	auto          bool
	writes        int
	failRead      error
	failWrite     error
}

func (l *legal) Read() (string, string, error) { return l.caption, l.text, l.failRead }
func (l *legal) Write(c, t string) error {
	if l.failWrite != nil {
		return l.failWrite
	}
	l.caption, l.text = c, t
	l.writes++
	return nil
}
func (l *legal) Held() (bool, error) { return l.auto, nil }

// The statistics' notice (v1.5, part 44e-3): set as the sign-in's legal notice while the held state has the computer
// gather; gathering from the start but only 14 days after an employee first signed in past the notice; counted again
// for a new announced day; the company's own notice or an automatic sign-in left alone (the helper's, 44e-3b), the
// agent's notice taken off for the latter; a group left out, or gathering off, takes the agent's own off.
func TestActivityNotice(t *testing.T) {
	now := time.Date(2027, 1, 2, 9, 0, 0, 0, time.Local)
	var signIns []time.Time
	l := &legal{}
	turned := 0
	a := &Agent{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: func() time.Time { return now },
		Legal: l, SignIns: func() ([]time.Time, error) { return signIns, nil }, OnGathering: func() { turned++ }}
	a.Identity.Computer = strings.Repeat("a", 64)
	pl := verify.ActivityNotice{Lang: "pl", Title: "Statystyki", Text: "Zbieramy czas pracy.\nSzczegóły w regulaminie."}
	en := verify.ActivityNotice{Lang: "en", Title: "Statistics", Text: "We gather the active time."}
	held := func(act *verify.Activity, groups ...string) {
		a.view.Store(&heldView{state: &verify.State{Activity: act,
			Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "PC", Groups: groups}}}})
	}
	on := &verify.Activity{On: true, Announced: "2027-01-01", Start: "2027-01-15", Notice: []verify.ActivityNotice{pl},
		LeftOut: []string{"board"}}
	round := func(at time.Time) { now = at; a.syncNotice() }

	// No legal notice to set (not Windows): nothing, nothing gathered
	none := &Agent{Dir: a.Dir, Log: a.Log, Clock: a.Clock}
	none.view.Store(&heldView{state: &verify.State{Activity: &verify.Activity{On: true, Announced: "2027-01-01",
		Start: "2027-01-15", Notice: []verify.ActivityNotice{{Lang: "en", Title: "T", Text: "x"}}, LeftOut: []string{}}}})
	none.syncNotice()
	if none.Gathering(now.AddDate(0, 1, 0)) {
		t.Fatal("no legal notice")
	}
	// None held, then gathering off: nothing
	round(now)
	held(&verify.Activity{Notice: []verify.ActivityNotice{}, LeftOut: []string{}})
	round(now)
	if l.writes != 0 || a.Gathering(now) {
		t.Fatalf("off: %+v", l)
	}
	// On: the notice set; not shown before an employee signs in after it
	held(on, "office")
	signIns = []time.Time{now.Add(-time.Hour)} // signed in before
	round(now)
	if l.caption != "Statystyki" || l.text != "Zbieramy czas pracy.\r\nSzczegóły w regulaminie." || a.noticeNow.Load().Shown != (time.Time{}) {
		t.Fatalf("set: %+v %+v", l, a.noticeNow.Load())
	}
	signIns = append(signIns, now.Add(2*time.Hour), now.Add(3*time.Hour))
	round(now.Add(4 * time.Hour))
	shown := now.Add(-2 * time.Hour) // the earliest after it was set
	if k := a.noticeNow.Load(); !k.Shown.Equal(shown) || !k.Set.Equal(now.Add(-4*time.Hour)) {
		t.Fatalf("shown: %+v", k)
	}
	// From the start, but not before 14 days after it was shown; told when it turns on
	if a.Gathering(time.Date(2027, 1, 15, 12, 0, 0, 0, time.Local)) || !a.Gathering(shown.AddDate(0, 0, 14)) ||
		a.Gathering(shown.AddDate(0, 0, 14).Add(-time.Second)) {
		t.Fatal("the 14 days")
	}
	late := &verify.Activity{On: true, Announced: "2027-01-01", Start: "2027-02-01", Notice: []verify.ActivityNotice{pl},
		LeftOut: []string{}}
	held(late, "office")
	if a.Gathering(time.Date(2027, 1, 31, 23, 59, 0, 0, time.Local)) || !a.Gathering(time.Date(2027, 2, 1, 0, 0, 0, 0, time.Local)) {
		t.Fatal("the start")
	}
	held(on, "office")
	round(shown.AddDate(0, 0, 14))
	if turned != 1 || !a.gatheringWas {
		t.Fatalf("told: %d", turned)
	}
	// Kept over the agent's start again
	b := &Agent{Dir: a.Dir, Log: a.Log, Clock: a.Clock, Legal: l, SignIns: a.SignIns}
	b.Identity = a.Identity
	b.view.Store(a.view.Load())
	b.loadNotice() // as Load does: gathering known before the loop's first round
	if !b.Gathering(now) {
		t.Fatal("kept: not known at the load")
	}
	b.syncNotice()
	if !b.Gathering(now) || l.writes != 1 {
		t.Fatalf("kept: %d", l.writes)
	}
	// Another language: the notice written again, its days as they were
	held(&verify.Activity{On: true, Announced: "2027-01-01", Start: "2027-01-15", Notice: []verify.ActivityNotice{en, pl},
		LeftOut: []string{}}, "office")
	round(now.Add(time.Minute))
	if l.caption != "Statistics / Statystyki" || !strings.HasPrefix(l.text, "Statistics\r\nWe gather the active time.\r\n\r\nStatystyki\r\n") ||
		!a.Gathering(now) {
		t.Fatalf("another language: %+v", l)
	}
	// A new announced day: counted again from a sign-in after it
	anew := &verify.Activity{On: true, Announced: "2027-01-10", Start: "2027-01-24", Notice: []verify.ActivityNotice{pl},
		LeftOut: []string{}}
	held(anew, "office")
	if a.Gathering(time.Date(2027, 3, 1, 0, 0, 0, 0, time.Local)) { // before the round that sees it: the notice kept is another day's
		t.Fatal("anew, not seen yet")
	}
	round(now.Add(time.Minute))
	if a.Gathering(time.Date(2027, 3, 1, 0, 0, 0, 0, time.Local)) || turned != 2 {
		t.Fatalf("anew: %d %+v", turned, a.noticeNow.Load())
	}
	signIns = []time.Time{now.Add(time.Hour)}
	round(now.Add(2 * time.Hour))
	if !a.Gathering(now.AddDate(0, 0, 14).Add(-time.Hour)) || a.Gathering(now.AddDate(0, 0, 14).Add(-2*time.Hour)) {
		t.Fatalf("anew, shown: %+v", a.noticeNow.Load())
	}
	// A group left out: the agent's notice taken off, nothing kept
	anew.LeftOut = []string{"Board"} // regardless of case
	held(anew, "board")
	round(now.Add(time.Minute))
	if l.caption != "" || l.text != "" || a.noticeNow.Load() != nil || a.Gathering(now.AddDate(0, 1, 0)) {
		t.Fatalf("left out: %+v", l)
	}
	if _, err := os.Stat(filepath.Join(a.Dir, ActivityNoticeFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("left out: kept")
	}

	// The company's own legal notice: left as it is, nothing shown by the sign-in; taken off by the company: the
	// agent's set
	l.caption, l.text = "Acme", "Authorized use only."
	held(on, "office")
	signIns = []time.Time{now.Add(time.Hour)}
	round(now.Add(2 * time.Hour))
	if l.caption != "Acme" || !a.noticeNow.Load().Helper || a.noticeNow.Load().Shown != (time.Time{}) {
		t.Fatalf("the company's own: %+v %+v", l, a.noticeNow.Load())
	}
	l.caption, l.text = "", ""
	round(now.Add(time.Minute))
	if l.caption != "Statystyki" || a.noticeNow.Load().Helper {
		t.Fatalf("the company's taken off: %+v", a.noticeNow.Load())
	}
	// Windows signing in by itself: the agent's taken off (it would hold the sign-in), its days kept
	signIns = []time.Time{now.Add(time.Hour)}
	round(now.Add(2 * time.Hour))
	l.auto = true
	round(now.Add(time.Minute))
	if l.caption != "" || !a.noticeNow.Load().Helper || a.noticeNow.Load().Shown.IsZero() {
		t.Fatalf("an automatic sign-in: %+v %+v", l, a.noticeNow.Load())
	}
	// Gathering off: the company's notice set since left as it is
	l.auto, l.caption, l.text = false, "Acme", "Authorized use only."
	held(nil)
	round(now.Add(time.Minute))
	if l.caption != "Acme" || a.noticeNow.Load() != nil {
		t.Fatalf("off, the company's: %+v", l)
	}
	// The legal notice unreadable: nothing changes, tried again
	l.failRead = errors.New("access denied")
	held(on, "office")
	round(now.Add(time.Minute))
	if a.noticeNow.Load() != nil {
		t.Fatal("unreadable")
	}
}

// The notice's guards (part 44e-3a's review): shown only while the sign-in shows the agent's notice (the company's
// own set after it, or an automatic sign-in, voids its setting, and a sign-in meanwhile isn't counted; set again, it
// counts from then), nor gathered then; kept before it is written, so a write that fails, or half done, isn't left
// behind; its days voided first when gathering turns off; a day ahead of the clock counted again.
func TestActivityNoticeGuards(t *testing.T) {
	now := time.Date(2027, 1, 2, 9, 0, 0, 0, time.Local)
	var signIns []time.Time
	l := &legal{}
	a := &Agent{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: func() time.Time { return now },
		Legal: l, SignIns: func() ([]time.Time, error) { return signIns, nil }}
	a.Identity.Computer = strings.Repeat("a", 64)
	on := &verify.Activity{On: true, Announced: "2027-01-01", Start: "2027-01-15",
		Notice: []verify.ActivityNotice{{Lang: "en", Title: "Statistics", Text: "We gather the active time."}}, LeftOut: []string{}}
	a.view.Store(&heldView{state: &verify.State{Activity: on}})
	round := func(at time.Time) { now = at; a.syncNotice() }
	later := time.Date(2027, 3, 1, 0, 0, 0, 0, time.Local)

	// The company's own set after the agent's, before anyone signed in: a sign-in past it isn't the notice shown
	round(now)
	l.caption, l.text = "Acme", "Authorized use only."
	round(now.Add(time.Minute))
	signIns = []time.Time{now.Add(time.Minute)}
	round(now.Add(2 * time.Minute))
	if k := a.noticeNow.Load(); !k.Helper || !k.Set.IsZero() || !k.Shown.IsZero() || l.caption != "Acme" {
		t.Fatalf("the company's own after: %+v %+v", k, l)
	}
	// The sign-in free again: set anew, the sign-in before not counted
	l.caption, l.text = "", ""
	round(now.Add(time.Minute))
	setAt := now
	if k := a.noticeNow.Load(); k.Helper || !k.Set.Equal(setAt) || !k.Shown.IsZero() || l.caption != "Statistics" {
		t.Fatalf("free again: %+v", k)
	}
	// Written again before anyone signed in (another text): counted from the new write
	signIns = []time.Time{now.Add(30 * time.Second)}
	other := *on
	other.Notice = []verify.ActivityNotice{{Lang: "en", Title: "Statistics", Text: "A text changed."}}
	a.view.Store(&heldView{state: &verify.State{Activity: &other}})
	round(now.Add(time.Minute))
	if k := a.noticeNow.Load(); !k.Set.Equal(now) || !k.Shown.IsZero() {
		t.Fatalf("written again: %+v", k)
	}
	a.view.Store(&heldView{state: &verify.State{Activity: on}})
	round(now.Add(time.Minute))
	// An automatic sign-in turned on: the agent's taken off, its setting void, the sign-in by itself not counted
	l.auto = true
	round(now.Add(time.Minute))
	signIns = append(signIns, now.Add(time.Minute))
	round(now.Add(2 * time.Minute))
	if k := a.noticeNow.Load(); !k.Helper || !k.Set.IsZero() || !k.Shown.IsZero() || l.caption != "" {
		t.Fatalf("an automatic sign-in: %+v %+v", k, l)
	}
	// Turned off again: set, shown; then the company's own: shown before, gathered still, the helper showing nothing
	l.auto = false
	round(now.Add(time.Minute))
	signIns = append(signIns, now.Add(time.Minute))
	round(now.Add(2 * time.Minute))
	if !a.Gathering(later) {
		t.Fatalf("shown: %+v", a.noticeNow.Load())
	}
	l.caption, l.text = "Acme", "Authorized use only."
	round(now.Add(time.Minute))
	if _, _, _, show := a.NoticeToShow(); !a.Gathering(later) || a.noticeNow.Load().Shown.IsZero() || show {
		t.Fatalf("the company's own, shown before: %+v", a.noticeNow.Load())
	}
	l.caption, l.text = "", ""
	round(now.Add(time.Minute))
	if !a.Gathering(later) {
		t.Fatal("free again, shown before")
	}

	// A write that fails: kept first, so gathering off takes nothing of the company's and leaves none of the agent's
	a.view.Store(&heldView{state: &verify.State{Activity: &verify.Activity{On: true, Announced: "2027-01-01",
		Start: "2027-01-15", Notice: []verify.ActivityNotice{{Lang: "en", Title: "Statistics", Text: "Another text."}},
		LeftOut: []string{}}}})
	l.failWrite = errors.New("access denied")
	round(now.Add(time.Minute))
	if k := keptOf(t, a.Dir); k == nil || k.Caption != "Statistics" || k.Text != "Another text." ||
		k.WasText != "We gather the active time." {
		t.Fatalf("kept first: %+v", k)
	}
	if !a.Gathering(later) { // the notice shown before still at the sign-in: the same announced day's
		t.Fatal("kept first: gathering")
	}
	// Half written (the title only): the agent's, written whole at the next round
	l.failWrite = nil
	l.caption, l.text = "Statistics", ""
	round(now.Add(time.Minute))
	if l.text != "Another text." || a.noticeNow.Load().Helper {
		t.Fatalf("half written: %+v", l)
	}
	// Gathering off, the legal notice unreadable: the days void at once, so turning on again shows it again
	l.failRead = errors.New("access denied")
	a.view.Store(&heldView{state: &verify.State{}})
	round(now.Add(time.Minute))
	if k := a.noticeNow.Load(); k == nil || k.Announced != "" || !k.Shown.IsZero() || k.Caption != "Statistics" {
		t.Fatalf("off, unreadable: %+v", k)
	}
	l.failRead = nil
	a.view.Store(&heldView{state: &verify.State{Activity: on}})
	if a.Gathering(later) {
		t.Fatal("on again, the same day: not shown again yet")
	}
	a.view.Store(&heldView{state: &verify.State{}})
	round(now.Add(time.Minute))
	if a.noticeNow.Load() != nil || l.caption != "" {
		t.Fatalf("off: %+v %+v", a.noticeNow.Load(), l)
	}
	if keptOf(t, a.Dir) != nil {
		t.Fatal("off: still kept")
	}

	// Set ahead of the clock (a clock set back since): never moved back, a sign-in while it is behind not counted;
	// the clock right again, one after the setting counts
	a.view.Store(&heldView{state: &verify.State{Activity: on}})
	round(now.Add(time.Minute))
	setAt = now
	back := now.AddDate(-7, 0, 0)
	signIns = []time.Time{back.Add(30 * time.Second)}
	round(back.Add(time.Minute))
	if k := a.noticeNow.Load(); !k.Shown.IsZero() || !k.Set.Equal(setAt) {
		t.Fatalf("ahead of the clock: %+v", k)
	}
	// A sign-in ahead of the clock isn't one past the notice either
	signIns = []time.Time{setAt.Add(time.Hour)}
	round(setAt.Add(time.Minute))
	if !a.noticeNow.Load().Shown.IsZero() {
		t.Fatal("a sign-in ahead of the clock")
	}
	round(setAt.Add(2 * time.Hour))
	if !a.noticeNow.Load().Shown.Equal(setAt.Add(time.Hour)) {
		t.Fatal("the clock right again")
	}
	// Set again while the clock is behind (the company's own notice come and gone, another text written): never
	// before the setting made void, or renewed
	for _, again := range []func(){
		func() { // the company's own, then none
			l.caption, l.text = "Acme", "Authorized use only."
			round(back.Add(time.Minute))
			l.caption, l.text = "", ""
		},
		func() { // another text
			other := *on
			other.Notice = []verify.ActivityNotice{{Lang: "en", Title: "Statistics", Text: "Changed again."}}
			a.view.Store(&heldView{state: &verify.State{Activity: &other}})
		},
	} {
		a.view.Store(&heldView{state: &verify.State{}})
		round(now.Add(time.Minute))
		a.view.Store(&heldView{state: &verify.State{Activity: on}})
		round(now.Add(time.Minute))
		setAt = now
		again()
		signIns = []time.Time{back.Add(90 * time.Second)}
		round(back.Add(time.Minute))
		round(back.Add(2 * time.Minute))
		if k := a.noticeNow.Load(); !k.Shown.IsZero() || !k.Set.Equal(setAt) {
			t.Fatalf("set again, the clock behind: %+v", k)
		}
	}
}

// keptOf is the notice kept in dir (nil: none).
func keptOf(t *testing.T, dir string) *noticeKept {
	t.Helper()
	var k noticeKept
	if err := read(dir, ActivityNoticeFile, &k); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		t.Fatal(err)
	}
	return &k
}

// A write of another notice that fails keeps the one the sign-in holds the agent's: taken off when gathering turns
// off, and by the uninstall (ClearNotice), a half one too; back from the helper's, the computer gathers only once its
// notice is written; the gathering reads the notice while a round changes it.
func TestActivityNoticeWrites(t *testing.T) {
	now := time.Date(2027, 2, 1, 9, 0, 0, 0, time.Local)
	signIns := []time.Time{}
	l := &legal{}
	a := &Agent{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: func() time.Time { return now },
		Legal: l, SignIns: func() ([]time.Time, error) { return signIns, nil }}
	a.Identity.Computer = strings.Repeat("a", 64)
	text := func(s string) *verify.Activity {
		return &verify.Activity{On: true, Announced: "2027-01-01", Start: "2027-01-15",
			Notice: []verify.ActivityNotice{{Lang: "en", Title: "Statistics", Text: s}}, LeftOut: []string{}}
	}
	held := func(act *verify.Activity) { a.view.Store(&heldView{state: &verify.State{Activity: act}}) }
	round := func(at time.Time) { now = at; a.syncNotice() }
	later := time.Date(2027, 4, 1, 0, 0, 0, 0, time.Local)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { // the gathering's reads, meanwhile
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				a.Gathering(later)
			}
		}
	}()
	defer func() { close(stop); <-done }()

	held(text("Old text."))
	round(now)
	signIns = []time.Time{now.Add(time.Minute)}
	round(now.Add(2 * time.Minute))
	// Another text, its write failing twice: the old one still the agent's
	held(text("New text."))
	l.failWrite = errors.New("access denied")
	round(now.Add(time.Minute))
	round(now.Add(time.Minute))
	if k := a.noticeNow.Load(); k.Helper || k.WasText != "Old text." || l.text != "Old text." {
		t.Fatalf("a write failing: %+v %+v", k, l)
	}
	// Gathering off: the old one taken off
	l.failWrite = nil
	held(nil)
	round(now.Add(time.Minute))
	if l.caption != "" || l.text != "" || a.noticeNow.Load() != nil {
		t.Fatalf("off after a write failing: %+v", l)
	}
	// The uninstall: the agent's, or half of it, taken off; another's left
	held(text("New text."))
	round(now.Add(time.Minute))
	for _, c := range []struct{ caption, text, left string }{
		{"Statistics", "New text.", ""}, {"Statistics", "", ""}, {"Acme", "Authorized use only.", "Acme"},
	} {
		l.caption, l.text = c.caption, c.text
		if err := ClearNotice(a.Dir, l); err != nil || l.caption != c.left {
			t.Errorf("the uninstall, %q %q: %v %+v", c.caption, c.text, err, l)
		}
	}
	if err := ClearNotice(t.TempDir(), l); err != nil {
		t.Error("the uninstall, none kept:", err)
	}
	// Shown, then the company's own: the helper's; taken off by the company, the agent's write failing: the helper's
	// still until it is written, gathered all along (shown before)
	l.caption, l.text = "Statistics", "New text."
	round(now.Add(time.Minute))
	signIns = []time.Time{now.Add(time.Minute)}
	round(now.Add(2 * time.Minute))
	l.caption, l.text = "Acme", "Authorized use only."
	round(now.Add(time.Minute))
	l.caption, l.text = "", ""
	l.failWrite = errors.New("access denied")
	round(now.Add(time.Minute))
	if !a.Gathering(later) || !a.noticeNow.Load().Helper {
		t.Fatalf("back, not written: %+v", a.noticeNow.Load())
	}
	l.failWrite = nil
	round(now.Add(time.Minute))
	if !a.Gathering(later) || a.noticeNow.Load().Helper || l.text != "New text." {
		t.Fatalf("back, written: %+v", a.noticeNow.Load())
	}
}

// Where the sign-in can't show the notice, the helper shows it (part 44e-3b) until an employee first presses its OK
// (decided 2027-01-01): the OK is the showing, its 14 days counted from it; an OK of another announced day, or with the
// clock behind the setting it follows, isn't counted; the gathering is told when the helper's notice comes and goes.
func TestActivityNoticeHelper(t *testing.T) {
	now := time.Date(2027, 2, 1, 9, 0, 0, 0, time.Local)
	l := &legal{caption: "Acme", text: "Authorized use only."}
	told := 0
	a := &Agent{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: func() time.Time { return now },
		Legal: l, SignIns: func() ([]time.Time, error) { return []time.Time{now.Add(-time.Second)}, nil },
		OnGathering: func() { told++ }}
	a.Identity.Computer = strings.Repeat("a", 64)
	// ok is an OK of the announced day's notice as the held state gives it
	ok := func(day string) (string, string, string) {
		v := a.view.Load()
		if v == nil || v.state == nil || v.state.Activity == nil {
			return day, "", ""
		}
		c, tx := noticeOf(v.state.Activity.Notice)
		return day, c, tx
	}
	on := &verify.Activity{On: true, Announced: "2027-01-01", Start: "2027-01-15", LeftOut: []string{},
		Notice: []verify.ActivityNotice{{Lang: "en", Title: "Statistics", Text: "We gather\nthe active time."}}}
	held := func(act *verify.Activity) { a.view.Store(&heldView{state: &verify.State{Activity: act}}) }
	round := func(at time.Time) { now = at; a.syncNotice() }
	later := time.Date(2027, 4, 1, 0, 0, 0, 0, time.Local)
	if _, _, _, show := a.NoticeToShow(); show || a.NoticeOK(ok("2027-01-01")) {
		t.Fatal("none held: shown")
	}
	// The company's own notice: the helper's to show, the sign-in's own left
	held(on)
	round(now)
	day, caption, text, show := a.NoticeToShow()
	if !show || day != "2027-01-01" || caption != "Statistics" || text != "We gather\r\nthe active time." ||
		l.caption != "Acme" || told != 1 {
		t.Fatalf("the helper's: %v %q %q %q %+v %d", show, day, caption, text, l, told)
	}
	// Another announced day held, before the round sees it: none shown, no OK of either day counted
	other := *on
	other.Announced, other.Start = "2027-01-10", "2027-01-24"
	held(&other)
	if _, _, _, show := a.NoticeToShow(); show || a.NoticeOK(ok("2027-01-10")) || a.NoticeOK(ok("2027-01-01")) {
		t.Fatalf("another day held: %v %+v", show, a.noticeNow.Load())
	}
	held(on)
	// A sign-in past the company's notice isn't a showing; an OK of another announced day isn't counted
	round(now.Add(time.Minute))
	if a.NoticeOK(ok("2026-12-01")) || !a.noticeNow.Load().Shown.IsZero() || a.Gathering(later) {
		t.Fatalf("another day's OK: %+v", a.noticeNow.Load())
	}
	// The clock behind the setting it follows (the sign-in's notice set, then the company's own): not counted; an OK
	// while the sign-in shows it isn't the helper's
	l.caption, l.text = "", ""
	a.SignIns = func() ([]time.Time, error) { return nil, nil }
	round(now.Add(time.Hour))
	setAt := now
	if _, _, _, show := a.NoticeToShow(); show || a.NoticeOK(ok("2027-01-01")) || !a.noticeNow.Load().Shown.IsZero() {
		t.Fatalf("the sign-in's: %v %+v", show, a.noticeNow.Load())
	}
	l.caption, l.text = "Acme", "Authorized use only."
	now = setAt.Add(time.Second)
	round(now)
	now = setAt.AddDate(0, 0, -3)
	if a.NoticeOK(ok("2027-01-01")) || !a.noticeNow.Load().Shown.IsZero() {
		t.Fatalf("an OK with the clock behind: %+v", a.noticeNow.Load())
	}
	// The window's notice of the text before (another written meanwhile): its OK not counted
	now = setAt.Add(time.Hour)
	if a.NoticeOK("2027-01-01", "Statistics", "An older text.") || !a.noticeNow.Load().Shown.IsZero() {
		t.Fatal("an OK of the text before counted")
	}
	// The clock behind the setting: nothing to show, so no OK asked for every minute
	now = setAt.AddDate(0, 0, -3)
	if _, _, _, show := a.NoticeToShow(); show {
		t.Fatal("shown with the clock behind")
	}
	// An employee presses OK: shown then, nothing more to show, gathering 14 days after; kept across a restart
	now = setAt.Add(time.Hour)
	okAt := now
	if !a.NoticeOK(ok("2027-01-01")) {
		t.Fatal("the OK not counted")
	}
	if a.NoticeOK(ok("2027-01-01")) || !a.noticeNow.Load().Shown.Equal(okAt) {
		t.Fatalf("a second OK: %+v", a.noticeNow.Load())
	}
	told = 0
	round(okAt.Add(time.Minute))
	if _, _, _, show := a.NoticeToShow(); show || told != 1 || a.Gathering(okAt.AddDate(0, 0, 14).Add(-time.Minute)) ||
		!a.Gathering(okAt.AddDate(0, 0, 14)) {
		t.Fatalf("shown by the OK: %v %d %+v", show, told, a.noticeNow.Load())
	}
	b := &Agent{Dir: a.Dir, Log: a.Log, Clock: a.Clock}
	b.view.Store(a.view.Load())
	b.loadNotice()
	if !b.Gathering(later) {
		t.Fatal("the OK not kept")
	}
	// A new announced day: shown again by the helper, until its own OK
	anew := *on
	anew.Announced, anew.Start = "2027-03-01", "2027-03-15"
	held(&anew)
	round(okAt.Add(2 * time.Minute))
	if day, _, _, show := a.NoticeToShow(); !show || day != "2027-03-01" || a.Gathering(later) ||
		a.NoticeOK(ok("2027-01-01")) {
		t.Fatalf("a new announced day: %v %q", show, day)
	}
	// Left out, or off: none shown
	out := anew
	out.LeftOut = []string{"Board"}
	a.view.Store(&heldView{state: &verify.State{Activity: &out,
		Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "PC", Groups: []string{"Board"}}}}})
	if _, _, _, show := a.NoticeToShow(); show || a.NoticeOK(ok("2027-03-01")) {
		t.Fatal("left out: shown")
	}
	held(nil)
	round(okAt.Add(3 * time.Minute))
	if _, _, _, show := a.NoticeToShow(); show {
		t.Fatal("off: shown")
	}
}
