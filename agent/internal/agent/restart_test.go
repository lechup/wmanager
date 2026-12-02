package agent

import (
	"errors"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
)

var warsaw = func() *time.Location {
	l, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		return time.FixedZone("CET", 3600)
	}
	return l
}()

// A window's occurrences: its days, over midnight, the next one after a time.
func TestWindowTimes(t *testing.T) {
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, warsaw) } // 2026-12-04 is a Friday
	night := verify.Window{Days: []string{"Friday", "Saturday"}, Start: "22:00", End: "02:00"}
	for _, c := range []struct {
		t      time.Time
		in     bool
		start  time.Time
		reason string
	}{{at(4, 21, 59), false, time.Time{}, "before"}, {at(4, 22, 0), true, at(4, 22, 0), "its start"},
		{at(5, 1, 59), true, at(4, 22, 0), "after midnight"}, {at(5, 2, 0), false, time.Time{}, "its end"},
		{at(5, 23, 0), true, at(5, 22, 0), "Saturday's"}, {at(6, 1, 0), true, at(5, 22, 0), "Saturday's after midnight"},
		{at(6, 23, 0), false, time.Time{}, "Sunday"}, {at(4, 1, 0), false, time.Time{}, "Thursday's night"}} {
		s, _, in := WindowAt(night, c.t)
		if in != c.in || !s.Equal(c.start) {
			t.Errorf("%s: %v %v", c.reason, in, s)
		}
	}
	if n := NextWindow(night, at(4, 23, 0)); !n.Equal(at(5, 22, 0)) {
		t.Errorf("next from inside: %v", n)
	}
	if n := NextWindow(night, at(6, 3, 0)); !n.Equal(at(11, 22, 0)) {
		t.Errorf("next over the week: %v", n)
	}
	if n := NextWindow(verify.Window{}, at(4, 1, 0)); !n.IsZero() {
		t.Errorf("no days: %v", n)
	}
	day := verify.Window{Days: []string{"Monday"}, Start: "18:00", End: "20:00"}
	if _, e, in := WindowAt(day, time.Date(2026, 12, 7, 19, 0, 0, 0, warsaw)); !in || e.Hour() != 20 {
		t.Errorf("a day's: %v %v", in, e)
	}
}

// fakeRestart is a computer for the Restarter: its clock, its need, a person signed in or not, what was shown,
// chosen, ended and restarted.
type fakeRestart struct {
	now       time.Time
	m         *verify.ComputerMaintenance
	needed    bool
	signedIn  bool
	showErr   error
	shown     []Notice
	choice    string
	ended     int
	restarted []string
	busy      bool
	dead      bool
	failRst   error
}

func newRestarter(t *testing.T, f *fakeRestart) *Restarter {
	return &Restarter{Dir: t.TempDir(), Now: func() time.Time { return f.now },
		Maintenance: func() *verify.ComputerMaintenance { return f.m }, Needed: func() bool { return f.needed },
		SignedIn: func() bool { return f.signedIn },
		Show: func(n Notice) error {
			if f.showErr != nil {
				return f.showErr
			}
			f.shown = append(f.shown, n)
			return nil
		},
		Choice:    func() (string, bool) { c := f.choice; f.choice = ""; return c, c != "" },
		EndNotice: func() { f.ended++ },
		Busy:      func() bool { return f.busy },
		Alive:     func() bool { return !f.dead },
		Restart: func(why string) error {
			if f.failRst != nil {
				return f.failRst
			}
			f.restarted = append(f.restarted, why)
			return nil
		},
		Log: slog.New(slog.DiscardHandler)}
}

// The restart: none without the maintenance's, off or not needed; in the window only, after the notice, postponed
// by the person's choices until the deadline, once in each window; at once with nobody signed in.
func TestRestarter(t *testing.T) {
	friday := verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"} // 2026-12-04 is a Friday
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, warsaw) }
	f := &fakeRestart{now: at(1, 10, 0), needed: true, signedIn: true}
	r := newRestarter(t, f)
	r.Step()
	f.m = &verify.ComputerMaintenance{Restart: false, NoticeMinutes: 15, DeadlineDays: 3, Window: friday}
	r.Step()
	if len(f.shown)+len(f.restarted) != 0 {
		t.Fatal("without the maintenance's restart")
	}
	f.m.Restart = true
	r.Step() // needed since Tuesday 10:00: the deadline Friday 10:00
	if len(f.shown)+len(f.restarted) != 0 {
		t.Fatal("outside the window")
	}
	// Friday's window, past the deadline: a notice with no postponing, the choice of an hour left, the restart at its end;
	// none in the window's first minutes (WindowGrace: the update starts there)
	f.now = at(4, 18, 0)
	r.Step()
	if len(f.shown) != 0 {
		t.Fatal("a notice in the window's first minutes")
	}
	f.now = at(4, 18, 5)
	r.Step()
	if len(f.shown) != 1 || !f.shown[0].RestartAt.Equal(at(4, 18, 20)) || !f.shown[0].Deadline.IsZero() || !f.shown[0].NextWindow.Equal(at(11, 18, 0)) {
		t.Fatalf("the notice past the deadline: %+v", f.shown)
	}
	f.now, f.choice = at(4, 18, 6), Choice1h
	r.Step()
	if f.ended != 0 || len(f.restarted) != 0 {
		t.Fatal("postponed past the deadline")
	}
	f.now = at(4, 18, 20)
	r.Step()
	if len(f.restarted) != 1 || f.ended != 1 {
		t.Fatalf("the notice's end: %q %d", f.restarted, f.ended)
	}
	// Still needed in the same window: not again
	f.now = at(4, 19, 0)
	r.Step()
	if len(f.shown) != 1 || len(f.restarted) != 1 {
		t.Fatal("twice in a window")
	}

	// A new need (after the restart), with its own deadline: postponed an hour, four, to the next window, then now
	f.needed = false
	r.Step()
	f.needed, f.now = true, at(4, 19, 30)
	r.Step() // needed since now: past its window's restart, so nothing until the next window
	f.now = at(11, 18, 5)
	r.Step()
	if len(f.shown) != 2 || !f.shown[1].Deadline.Equal(at(7, 19, 30)) && !f.shown[1].Deadline.IsZero() {
		t.Fatalf("the next window's notice: %+v", f.shown)
	}
	// Past that deadline (Monday): no postponing; make one that allows it
	f.needed = false
	r.Step()
	f.needed, f.now = true, at(11, 18, 30)
	r.save(restartRecord{}) // a new need, no restart in this window yet
	r.Step()
	if len(f.shown) != 3 || !f.shown[2].Deadline.Equal(at(14, 18, 30)) {
		t.Fatalf("a notice with postponing: %+v", f.shown[len(f.shown)-1])
	}
	f.now, f.choice = at(11, 18, 31), Choice1h
	r.Step()
	if rec := r.record(); !rec.PostponedUntil.Equal(at(11, 19, 31)) || !rec.NoticeAt.IsZero() || f.ended != 3 {
		t.Fatalf("an hour: %+v", rec)
	}
	f.now = at(11, 19, 0)
	r.Step()
	if len(f.shown) != 3 {
		t.Fatal("shown while postponed")
	}
	f.now = at(11, 19, 31)
	r.Step()
	if len(f.shown) != 4 {
		t.Fatal("not shown after the hour")
	}
	f.now, f.choice = at(11, 19, 32), ChoiceNext
	r.Step()
	if rec := r.record(); !rec.PostponedUntil.Equal(at(14, 18, 30)) { // the next window (the 18th) past the deadline: the deadline
		t.Fatalf("the next window, bounded: %+v", rec)
	}
	// Nobody signed in, in the window: at once
	r.save(restartRecord{NeededSince: at(11, 18, 30)})
	f.signedIn, f.now = false, at(11, 21, 0)
	r.Step()
	if len(f.restarted) != 2 {
		t.Fatalf("nobody signed in: %q", f.restarted)
	}
	// "Now", chosen: at once
	r.save(restartRecord{NeededSince: at(18, 17, 0)})
	f.signedIn, f.now = true, at(18, 18, 5)
	r.Step()
	f.choice = ChoiceNow
	r.Step()
	if len(f.restarted) != 3 {
		t.Fatalf("now: %q", f.restarted)
	}
	// The notice failing before the deadline: tried again, not restarted
	r.save(restartRecord{NeededSince: at(25, 17, 0)})
	f.showErr, f.now = errors.New("no session"), at(25, 18, 5)
	r.Step()
	f.now = at(25, 18, 30)
	r.Step()
	if len(f.restarted) != 3 || !r.record().NoticeAt.IsZero() {
		t.Fatal("restarted without its notice before the deadline")
	}
	// Not needed any more during a notice: it ends
	f.showErr = nil
	r.Step()
	ended := f.ended
	f.needed = false
	r.Step()
	if f.ended != ended+1 || r.record().NeededSince.IsZero() || r.record().NotSince.IsZero() {
		t.Fatalf("no longer needed: %d %+v", f.ended, r.record())
	}
	f.now = f.now.Add(NeededGrace)
	r.Step()
	if !r.record().NeededSince.IsZero() {
		t.Fatalf("forgotten after the grace: %+v", r.record())
	}
	if !slices.ContainsFunc(f.restarted, func(s string) bool { return s == "wmanager: restart now, chosen on the notice" }) {
		t.Fatalf("the reasons: %q", f.restarted)
	}
}

// The restart's guards: it waits for the update (a job) running; no notice that wouldn't end in the window; a
// notice left from a window gone by restarts nothing; a notice gone before its time is shown again; a restart that
// failed is tried again; a need gone a moment keeps its deadline.
func TestRestarterGuards(t *testing.T) {
	friday := verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"}
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, warsaw) }
	f := &fakeRestart{now: at(4, 18, 0), needed: true, signedIn: false,
		m: &verify.ComputerMaintenance{Restart: true, NoticeMinutes: 15, DeadlineDays: 3, Window: friday}}
	r := newRestarter(t, f)
	r.Step()
	if len(f.restarted) != 0 {
		t.Fatal("restarted at the window's start, before the update took its lock")
	}
	f.signedIn, f.busy, f.now = true, true, at(4, 18, 5)
	r.Step()
	if len(f.shown) != 0 {
		t.Fatal("a notice while the update runs")
	}
	f.busy = false
	r.Step()
	if len(f.shown) != 1 {
		t.Fatal("no notice once it ended")
	}
	f.busy, f.now = true, at(4, 18, 20)
	r.Step()
	if len(f.restarted) != 0 {
		t.Fatal("restarted while a job runs")
	}
	f.busy = false
	r.Step()
	if len(f.restarted) != 1 {
		t.Fatal("not restarted once it ended")
	}

	// Next Friday: too late in the window for the notice; then a notice outlived by the window (asleep)
	r.save(restartRecord{NeededSince: at(11, 10, 0)})
	f.now = at(11, 21, 50)
	r.Step()
	if len(f.shown) != 1 {
		t.Fatal("a notice that wouldn't end in the window")
	}
	f.now = at(11, 20, 0)
	r.Step()
	f.now = at(12, 9, 0)
	r.Step()
	if len(f.restarted) != 1 || !r.record().NoticeAt.IsZero() {
		t.Fatalf("restarted outside the window: %q", f.restarted)
	}

	// A notice gone before its time, before the deadline: shown again, not restarted unseen
	f.now = at(18, 18, 5)
	r.save(restartRecord{NeededSince: at(17, 10, 0)})
	r.Step()
	shown := len(f.shown)
	f.dead, f.now = true, at(18, 18, 6)
	r.Step()
	f.dead = false
	r.Step()
	if len(f.shown) != shown+1 || len(f.restarted) != 1 {
		t.Fatalf("shown again: %d %q", len(f.shown), f.restarted)
	}

	// A restart that failed: tried again
	f.failRst, f.choice = errors.New("shutdown.exe: denied"), ChoiceNow
	r.Step()
	if rec := r.record(); !rec.LastRestart.Before(at(18, 0, 0)) {
		t.Fatalf("a failed restart counted: %+v", rec)
	}
	f.failRst = nil
	r.Step() // the notice again
	f.choice = ChoiceNow
	r.Step()
	if len(f.restarted) != 2 {
		t.Fatalf("not tried again: %q", f.restarted)
	}

	// A need gone a moment keeps its deadline
	r.save(restartRecord{NeededSince: at(18, 10, 0)})
	f.needed, f.now = false, at(25, 9, 0)
	r.Step()
	f.needed, f.now = true, at(25, 9, 30)
	r.Step()
	if rec := r.record(); !rec.NeededSince.Equal(at(18, 10, 0)) || !rec.NotSince.IsZero() {
		t.Fatalf("the deadline moved: %+v", rec)
	}
}
