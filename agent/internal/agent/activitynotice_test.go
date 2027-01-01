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
func (l *legal) AutoSignIn() (bool, error) { return l.auto, nil }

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
	// Turned off again: set, shown; then the company's own: not gathered while the sign-in doesn't show it
	l.auto = false
	round(now.Add(time.Minute))
	signIns = append(signIns, now.Add(time.Minute))
	round(now.Add(2 * time.Minute))
	if !a.Gathering(later) {
		t.Fatalf("shown: %+v", a.noticeNow.Load())
	}
	l.caption, l.text = "Acme", "Authorized use only."
	round(now.Add(time.Minute))
	if a.Gathering(later) || a.noticeNow.Load().Shown.IsZero() {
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
	if c, tx, ok, err := NoticeWritten(a.Dir); !ok || err != nil || c != "Statistics" || tx != "Another text." {
		t.Fatalf("kept first: %q %q %v %v", c, tx, ok, err)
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
	if _, _, ok, err := NoticeWritten(a.Dir); ok || err != nil {
		t.Fatal("off: still kept")
	}

	// Set and shown ahead of the clock (a clock set back since): shown again
	a.view.Store(&heldView{state: &verify.State{Activity: on}})
	round(now.Add(time.Minute))
	signIns = []time.Time{now.Add(time.Minute)}
	round(now.Add(2 * time.Minute))
	back := now.AddDate(0, 0, -3)
	round(back)
	if k := a.noticeNow.Load(); !k.Shown.IsZero() || !k.Set.Equal(back) {
		t.Fatalf("ahead of the clock: %+v", k)
	}
	// A sign-in ahead of the clock isn't one past the notice either
	signIns = []time.Time{back.Add(time.Hour)}
	round(back.Add(time.Minute))
	if !a.noticeNow.Load().Shown.IsZero() {
		t.Fatal("a sign-in ahead of the clock")
	}
}
