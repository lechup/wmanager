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

// The day the clocks go forward (Warsaw, Sunday 2027-03-28: 02:00 is 03:00): over midnight is told by the clock's
// times, as the payload does, not by the instants, which make 02:00 and 03:00 the same.
func TestWindowSpringForward(t *testing.T) {
	if warsaw.String() != "Europe/Warsaw" {
		t.Skip("no time zone data for Europe/Warsaw")
	}
	at := func(d, h, m int) time.Time { return time.Date(2027, 3, d, h, m, 0, 0, warsaw) }
	if wd := at(28, 12, 0).Weekday(); wd != time.Sunday {
		t.Fatalf("2027-03-28 is a %s", wd)
	}
	gap := verify.Window{Days: []string{"Sunday"}, Start: "02:00", End: "03:00"}
	for _, c := range []struct {
		t      time.Time
		reason string
	}{{at(28, 3, 30), "after 03:00 that day"}, {at(28, 12, 0), "midday"}, {at(29, 2, 30), "Monday's night"}} {
		if s, e, in := WindowAt(gap, c.t); in {
			t.Errorf("%s: in the window %v-%v (it ran to the next day)", c.reason, s, e)
		}
	}
	if n := NextWindow(gap, at(28, 12, 0)); !n.Equal(time.Date(2027, 4, 4, 2, 0, 0, 0, warsaw)) {
		t.Errorf("the next one: %v", n)
	}
	// Over midnight into that night, and one going through the hour skipped
	night := verify.Window{Days: []string{"Saturday"}, Start: "23:00", End: "04:00"}
	if s, e, in := WindowAt(night, at(28, 3, 30)); !in || !s.Equal(at(27, 23, 0)) || !e.Equal(at(28, 4, 0)) {
		t.Errorf("over midnight: %v %v %v", in, s, e)
	}
	early := verify.Window{Days: []string{"Sunday"}, Start: "01:00", End: "04:00"}
	if _, e, in := WindowAt(early, at(28, 3, 30)); !in || !e.Equal(at(28, 4, 0)) {
		t.Errorf("through the hour skipped: %v %v", in, e)
	}
}

// fakeRestart is a computer for the Restarter: its clock, its need, a person signed in or not, what was shown,
// chosen, ended and restarted.
type fakeRestart struct {
	now        time.Time
	m          *verify.ComputerMaintenance
	needed     bool
	signedIn   bool
	showErr    error
	shown      []Notice
	choice     string
	ended      int
	restarted  []string
	busy       bool
	dead       bool
	failRst    error
	bios       BIOSUpdateWait // the BIOS update's part (v1.4, part 33d-2)
	flashOK    bool           // its install ran (else refused: dropped)
	flashBatt  bool           // not installed: no mains power (tried, kept)
	flashNot   bool           // not tried (the agent's update)
	flashWin   bool           // not installed: firmware Windows staged waits for a restart (tried, kept)
	flashBusy  bool           // a job begins during the install
	flashIn    bool           // a person signs in during the install
	flashTook  time.Duration  // the install's time on the clock
	flashes    int
	flashRsts  int // restarts started for an install that ran
	installing int // the install under way shown
}

func newRestarter(t *testing.T, f *fakeRestart) *Restarter {
	return &Restarter{Dir: t.TempDir(), Now: func() time.Time { return f.now },
		Maintenance: func() *verify.ComputerMaintenance { return f.m }, Needed: func() bool { return f.needed },
		SignedIn: func() bool { return f.signedIn },
		Show: func(n Notice) error {
			if f.showErr != nil {
				return f.showErr
			}
			if n.Installing {
				f.installing++
				return nil
			}
			f.shown = append(f.shown, n)
			return nil
		},
		Choice:    func() (string, bool) { c := f.choice; f.choice = ""; return c, c != "" },
		EndNotice: func() { f.ended++ },
		Busy:      func() bool { return f.busy },
		Alive:     func() bool { return !f.dead },
		BIOS:      func() BIOSUpdateWait { return f.bios },
		Flash: func() BIOSFlash {
			if f.flashNot {
				return BIOSNotTried
			}
			f.flashes++
			f.busy, f.signedIn = f.busy || f.flashBusy, f.signedIn || f.flashIn
			f.now = f.now.Add(f.flashTook)
			switch {
			case f.flashOK:
				f.bios = BIOSUpdateWait{Flashed: true, At: f.bios.At}
				return BIOSRan
			case f.flashWin:
				f.bios.Tried = f.now
				return BIOSWindowsRestart
			case f.flashBatt:
				f.bios.Tried = f.now
			default:
				f.bios = BIOSUpdateWait{}
			}
			return BIOSUnchanged
		},
		FlashRestart: func() { f.flashRsts++ },
		Restart: func(why string) error {
			if f.failRst != nil {
				return f.failRst
			}
			f.restarted = append(f.restarted, why)
			if f.bios.Flashed { // restarted after its install: done
				f.bios = BIOSUpdateWait{}
			}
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
	// Friday's window, past the deadline: a notice with no postponing, the restart at its end; none in the window's
	// first minutes (WindowGrace: the update starts there)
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
	f.now = at(4, 18, 19)
	r.Step()
	if f.ended != 0 || len(f.restarted) != 0 {
		t.Fatal("restarted before the notice's end")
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
	// A job started during the notice, running at its end: the restart waits, and when the job ends (an hour later,
	// still in the window) a notice comes again first, not the restart at once
	f.busy, f.now = true, at(4, 18, 20)
	r.Step()
	if len(f.restarted) != 0 {
		t.Fatal("restarted while a job runs")
	}
	f.now = at(4, 19, 20)
	r.Step()
	if len(f.shown) != 1 {
		t.Fatal("a notice while the job runs")
	}
	f.busy = false
	r.Step()
	if len(f.restarted) != 0 || len(f.shown) != 2 || !f.shown[1].RestartAt.Equal(at(4, 19, 35)) {
		t.Fatalf("once the job ended, no notice again before the restart: %q %+v", f.restarted, f.shown)
	}
	f.now = at(4, 19, 35)
	r.Step()
	if len(f.restarted) != 1 {
		t.Fatal("not restarted at the new notice's end")
	}

	// Next Friday: too late in the window for the notice; then a notice outlived by the window (asleep)
	r.save(restartRecord{NeededSince: at(11, 10, 0)})
	f.now = at(11, 21, 50)
	r.Step()
	if len(f.shown) != 2 {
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

// Never restarted unseen with a person signed in: woken after the notice's end, a notice again; "restart now" while a
// run goes on waits for it (within the window); a postponement refused past the deadline, or a notice gone past it,
// shows the notice again, once in the window; a deadline shortened since cuts a postponement.
func TestRestarterUnseen(t *testing.T) {
	friday := verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"} // 2026-12-04 is a Friday
	at := func(d, h, m, s int) time.Time { return time.Date(2026, 12, d, h, m, s, 0, warsaw) }
	fresh := func(needed time.Time) (*fakeRestart, *Restarter) {
		f := &fakeRestart{needed: true, signedIn: true,
			m: &verify.ComputerMaintenance{Restart: true, NoticeMinutes: 15, DeadlineDays: 3, Window: friday}}
		r := newRestarter(t, f)
		r.save(restartRecord{NeededSince: needed})
		return f, r
	}

	// Woken from sleep in the same window after the notice's end: a notice again, not the restart at once; a moment
	// late (within RestartLate) is the restart
	f, r := fresh(at(3, 10, 0, 0))
	f.now = at(4, 18, 5, 0)
	r.Step()
	f.now = at(4, 19, 0, 0)
	r.Step()
	if len(f.restarted) != 0 || f.ended != 1 || !r.record().NoticeAt.IsZero() {
		t.Fatalf("restarted on waking: %q %+v", f.restarted, r.record())
	}
	r.Step()
	if len(f.shown) != 2 || !f.shown[1].RestartAt.Equal(at(4, 19, 15, 0)) || f.shown[1].Deadline.IsZero() {
		t.Fatalf("no notice again on waking: %+v", f.shown)
	}
	f.now = at(4, 19, 15, 40)
	r.Step()
	if len(f.restarted) != 1 {
		t.Fatalf("not restarted a moment after the notice's end: %q", f.restarted)
	}

	// "Restart now" while a job runs: not at once, the job first, then the restart without another notice
	f, r = fresh(at(3, 10, 0, 0))
	f.now = at(4, 18, 5, 0)
	r.Step()
	f.busy, f.choice, f.now = true, ChoiceNow, at(4, 18, 10, 0)
	r.Step()
	if len(f.restarted) != 0 || f.ended != 1 || r.record().NowAt.IsZero() {
		t.Fatalf("restart now while a job runs: %q %+v", f.restarted, r.record())
	}
	f.now = at(4, 18, 40, 0)
	r.Step()
	if len(f.restarted) != 0 || len(f.shown) != 1 {
		t.Fatalf("restarted, or a notice, while the job still runs: %q %d", f.restarted, len(f.shown))
	}
	f.busy = false
	r.Step()
	if len(f.restarted) != 1 || f.restarted[0] != "wmanager: restart now, chosen on the notice, after the run it waited for" {
		t.Fatalf("not restarted once the job ended: %q", f.restarted)
	}
	// ... a job running past the window's end: none outside it, the next window's notice
	f, r = fresh(at(3, 10, 0, 0))
	f.now = at(4, 18, 5, 0)
	r.Step()
	f.busy, f.choice, f.now = true, ChoiceNow, at(4, 18, 10, 0)
	r.Step()
	f.busy, f.now = false, at(4, 22, 10, 0)
	r.Step()
	if len(f.restarted) != 0 || !r.record().NowAt.IsZero() {
		t.Fatalf("restarted outside the window: %q %+v", f.restarted, r.record())
	}
	f.now = at(11, 18, 5, 0)
	r.Step()
	if len(f.restarted) != 0 || len(f.shown) != 2 {
		t.Fatalf("the next window: %q %d", f.restarted, len(f.shown))
	}

	// A postponement chosen just before the deadline, taken just after it: refused, the notice shown again without
	// the postponing (not the restart, at its time, with nothing on the screen); a second refused isn't shown again
	f, r = fresh(at(1, 18, 10, 0)) // the deadline Friday 18:10
	f.now = at(4, 18, 5, 0)
	r.Step()
	if !f.shown[0].Deadline.Equal(at(4, 18, 10, 0)) {
		t.Fatalf("the notice's deadline: %+v", f.shown[0])
	}
	f.choice, f.now = Choice1h, at(4, 18, 10, 15)
	r.Step()
	if rec := r.record(); len(f.restarted) != 0 || !rec.NoticeAt.IsZero() || !rec.PostponedUntil.IsZero() {
		t.Fatalf("a postponement past the deadline: %q %+v", f.restarted, rec)
	}
	f.now = at(4, 18, 10, 35)
	r.Step()
	if len(f.shown) != 2 || !f.shown[1].Deadline.IsZero() || !f.shown[1].RestartAt.Equal(at(4, 18, 25, 35)) {
		t.Fatalf("not shown again without the postponing: %+v", f.shown)
	}
	f.choice, f.now = Choice4h, at(4, 18, 11, 0)
	r.Step()
	f.now = at(4, 18, 11, 20)
	r.Step()
	if len(f.shown) != 2 || len(f.restarted) != 0 {
		t.Fatalf("a second refused: %d %q", len(f.shown), f.restarted)
	}
	f.now = at(4, 18, 25, 35)
	r.Step()
	if len(f.restarted) != 1 {
		t.Fatalf("not restarted at the end of the notice shown again: %q", f.restarted)
	}

	// A notice gone before its time past the deadline: shown again once in the window, then the restart at its time
	f, r = fresh(at(1, 10, 0, 0))
	f.now = at(4, 18, 5, 0)
	r.Step()
	f.dead, f.now = true, at(4, 18, 6, 0)
	r.Step()
	f.dead, f.now = false, at(4, 18, 6, 20)
	r.Step()
	if len(f.shown) != 2 || len(f.restarted) != 0 || !f.shown[1].Deadline.IsZero() {
		t.Fatalf("gone past the deadline, not shown again: %+v %q", f.shown, f.restarted)
	}
	f.dead, f.now = true, at(4, 18, 7, 0)
	r.Step()
	r.Step()
	if len(f.shown) != 2 || len(f.restarted) != 0 {
		t.Fatalf("gone again: %d %q", len(f.shown), f.restarted)
	}
	f.now = at(4, 18, 21, 20)
	r.Step()
	if len(f.restarted) != 1 {
		t.Fatalf("not restarted at its time: %q", f.restarted)
	}

	// A postponement cut by a deadline shortened since (a new state)
	f, r = fresh(at(1, 19, 0, 0))
	f.m.DeadlineDays = 5 // Sunday 19:00
	f.now = at(4, 18, 5, 0)
	r.Step()
	f.choice, f.now = Choice4h, at(4, 18, 6, 0)
	r.Step()
	if rec := r.record(); !rec.PostponedUntil.Equal(at(4, 22, 6, 0)) {
		t.Fatalf("four hours: %+v", rec)
	}
	f.m.DeadlineDays = 3 // Friday 19:00
	f.now = at(4, 19, 1, 0)
	r.Step()
	if len(f.shown) != 2 || !f.shown[1].Deadline.IsZero() {
		t.Fatalf("still postponed past the new deadline: %+v", f.shown)
	}
}

// JobsRunning, asked by the restart's goroutine, and the poll's making the jobs' state race no more.
// Past the deadline a person can't hold the restart off: a notice closed before its time comes again shortened to the
// window's end (not left for a next window it wouldn't fit either), the restart at its end; a computer put to sleep
// past each notice's end gets one notice again, then the restart.
func TestRestarterPastDeadline(t *testing.T) {
	friday := verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"} // 2026-12-04 is a Friday
	at := func(d, h, m, s int) time.Time { return time.Date(2026, 12, d, h, m, s, 0, warsaw) }
	fresh := func() (*fakeRestart, *Restarter) {
		f := &fakeRestart{needed: true, signedIn: true,
			m: &verify.ComputerMaintenance{Restart: true, NoticeMinutes: 15, DeadlineDays: 1, Window: friday}}
		r := newRestarter(t, f)
		r.save(restartRecord{NeededSince: at(1, 10, 0, 0)}) // its deadline long gone
		return f, r
	}
	f, r := fresh()
	f.now = at(4, 21, 40, 0)
	r.Step()
	if len(f.shown) != 1 || !f.shown[0].RestartAt.Equal(at(4, 21, 55, 0)) || !f.shown[0].Deadline.IsZero() {
		t.Fatalf("the notice past the deadline: %+v", f.shown)
	}
	f.dead, f.now = true, at(4, 21, 50, 0) // closed (its process ended) before its time
	r.Step()
	f.dead = false
	r.Step()
	if len(f.shown) != 2 || !f.shown[1].RestartAt.Equal(at(4, 21, 59, 0)) {
		t.Fatalf("not shown again, shortened to the window's end: %+v", f.shown)
	}
	f.dead, f.now = true, at(4, 21, 52, 0) // closed again: no third, the restart at its time
	r.Step()
	f.now = at(4, 21, 59, 5)
	r.Step()
	if len(f.restarted) != 1 || len(f.shown) != 2 {
		t.Fatalf("not restarted at the shortened notice's end: %q %d", f.restarted, len(f.shown))
	}

	// Asleep past the notice's end, twice in a window: the notice again once, then the restart
	f, r = fresh()
	f.now = at(4, 18, 10, 0)
	r.Step()
	f.now = at(4, 19, 0, 0) // woken long after its end
	r.Step()
	r.Step()
	if len(f.restarted) != 0 || len(f.shown) != 2 {
		t.Fatalf("the first time: a notice again: %q %d", f.restarted, len(f.shown))
	}
	f.now = at(4, 20, 0, 0) // asleep past its end again
	r.Step()
	if len(f.restarted) != 1 || len(f.shown) != 2 {
		t.Fatalf("the second time: the restart: %q %d", f.restarted, len(f.shown))
	}
	// With under two minutes of the window left, at once rather than a notice that can't end in it
	f, r = fresh()
	f.now = at(4, 21, 58, 30)
	r.Step()
	if len(f.restarted) != 1 || len(f.shown) != 0 {
		t.Fatalf("the window ending: %q %d", f.restarted, len(f.shown))
	}
}

// The clocks' changes as the payload's clock rule reads a window (Test-WmInWindow): a time skipped is the change's
// moment, one repeated its first.
func TestWindowClockChanges(t *testing.T) {
	sunday := func(start, end string) verify.Window {
		return verify.Window{Days: []string{"Sunday"}, Start: start, End: end}
	}
	forward := time.Date(2026, 3, 29, 12, 0, 0, 0, warsaw) // 02:00 CET becomes 03:00 CEST
	if s, e, ok := occurrence(sunday("02:00", "02:30"), forward); !ok || !s.Equal(e) {
		t.Fatalf("a window the clocks skip: %v %v %v", s, e, ok)
	}
	if _, e, _ := occurrence(sunday("01:00", "02:30"), forward); !e.Equal(time.Date(2026, 3, 29, 3, 0, 0, 0, warsaw)) {
		t.Fatalf("its end skipped: the change's moment, not %v", e)
	}
	back := time.Date(2026, 10, 25, 12, 0, 0, 0, warsaw) // 03:00 CEST becomes 02:00 CET
	_, e, _ := occurrence(sunday("01:00", "02:30"), back)
	if _, off := e.Zone(); off != 2*3600 {
		t.Fatalf("its end repeated: the first (CEST), not %v", e)
	}
}

func TestJobsRunningConcurrently(t *testing.T) {
	a := &Agent{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			a.JobsRunning()
		}
	}()
	a.jobsState()
	<-done
	if a.JobsRunning() {
		t.Fatal("jobs running with none started")
	}
}
