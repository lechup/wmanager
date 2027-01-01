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
}

func (l *legal) Read() (string, string, error) { return l.caption, l.text, l.failRead }
func (l *legal) Write(c, t string) error       { l.caption, l.text = c, t; l.writes++; return nil }
func (l *legal) AutoSignIn() (bool, error)     { return l.auto, nil }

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
