package agent

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
)

// The BIOS update in the restart (v1.4, part 33d-2): one waiting brings the notice whatever the maintenance's
// restart, its install at the notice's end and the restart after; one not installed restarts nothing else needing
// none; asked for at once, its notice comes outside the window until the first window after it.
func TestRestarterBIOS(t *testing.T) {
	friday := verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"} // 2026-12-04 is a Friday
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, warsaw) }
	f := &fakeRestart{now: at(4, 18, 0), signedIn: true, flashOK: true,
		m: &verify.ComputerMaintenance{Restart: false, NoticeMinutes: 15, DeadlineDays: 3, Window: friday}}
	r := newRestarter(t, f)
	r.Step()
	if len(f.shown) != 0 || f.flashes != 0 {
		t.Fatal("nothing waiting")
	}
	// Fetched at the window's start: the notice after its first minutes, the maintenance's restart off
	f.bios = BIOSUpdateWait{Waiting: true}
	r.Step()
	f.now = at(4, 18, 5)
	r.Step()
	if len(f.shown) != 1 || f.shown[0].Deadline.IsZero() || !f.shown[0].BIOS || f.shown[0].Final {
		t.Fatalf("the BIOS update's notice: %+v", f.shown)
	}
	// Postponed an hour: nothing installed meanwhile
	f.now, f.choice = at(4, 18, 6), Choice1h
	r.Step()
	f.now = at(4, 18, 30)
	r.Step()
	if f.flashes != 0 || len(f.shown) != 1 {
		t.Fatalf("installed or shown before the postponement's end: %d %d", f.flashes, len(f.shown))
	}
	f.now = at(4, 19, 6)
	r.Step()
	// Restart now: installed (in 20 minutes), restarted at once, the restart counted
	f.now, f.choice, f.flashTook = at(4, 19, 7), ChoiceNow, 20*time.Minute
	r.Step()
	if f.flashes != 1 || len(f.restarted) != 1 || !strings.Contains(f.restarted[0], "after the BIOS update's install") ||
		f.flashRsts != 1 || len(f.shown) != 2 || f.installing != 1 || f.ended < 1 {
		t.Fatalf("restart now: %d %q %d %d", f.flashes, f.restarted, f.flashRsts, f.installing)
	}
	f.flashTook = 0

	// Not tried (the agent's own update): its record kept, its notice again
	f.restarted, f.shown, f.flashNot, f.bios = nil, nil, true, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{})
	f.now = at(11, 18, 10)
	r.Step()
	f.now = at(11, 18, 25)
	r.Step()
	if rec := r.record(); len(f.restarted) != 0 || rec.NeededSince.IsZero() || !rec.NoticeAt.IsZero() {
		t.Fatalf("not tried: %q %+v", f.restarted, rec)
	}
	f.now = at(11, 18, 26)
	r.Step()
	if len(f.shown) != 2 {
		t.Fatalf("not tried, its notice again: %+v", f.shown)
	}
	f.flashNot = false

	// Its install found no mains power, nothing else needing the restart: none, its record cleared (the last restart
	// kept); no notice again in that window, the next window's
	last := at(1, 3, 0)
	f.restarted, f.shown, f.flashOK, f.flashBatt, f.bios = nil, nil, false, true, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{LastRestart: last})
	f.now = at(11, 18, 30)
	r.Step()
	f.now = at(11, 18, 45)
	r.Step()
	if rec := r.record(); f.flashes != 2 || len(f.restarted) != 0 || !rec.LastRestart.Equal(last) ||
		(rec != restartRecord{LastRestart: rec.LastRestart}) {
		t.Fatalf("not on mains power: %d %q %+v", f.flashes, f.restarted, rec)
	}
	for _, m := range []int{46, 60, 90, 150} {
		f.now = at(11, 18, 0).Add(time.Duration(m) * time.Minute)
		r.Step()
	}
	if len(f.shown) != 1 || f.flashes != 2 {
		t.Fatalf("again in the same window: %d %d", len(f.shown), f.flashes)
	}
	f.now = at(18, 18, 10)
	r.Step()
	if len(f.shown) != 2 {
		t.Fatalf("the next window: %+v", f.shown)
	}
	// Refused there, with Windows waiting for a restart too (the maintenance's restart on): the restart comes
	f.m.Restart, f.needed, f.flashBatt = true, true, false
	f.now = at(18, 18, 25)
	r.Step()
	if f.flashes != 3 || len(f.restarted) != 1 || strings.Contains(f.restarted[0], "BIOS") || f.bios.Waiting || f.flashRsts != 1 {
		t.Fatalf("Windows' restart: %d %q", f.flashes, f.restarted)
	}
	f.m.Restart, f.needed = false, false

	// Nobody signed in: installed, restarted at once
	f.restarted, f.flashOK, f.signedIn, f.bios = nil, true, false, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{})
	f.now = at(25, 18, 10)
	r.Step()
	if f.flashes != 4 || len(f.restarted) != 1 || f.bios != (BIOSUpdateWait{}) || f.flashRsts != 2 {
		t.Fatalf("nobody signed in: %d %q", f.flashes, f.restarted)
	}
	// Shown to a person signed in only: restart now, not tried, on battery, refused with Windows' restart
	if n := f.installing; n != 4 {
		t.Fatalf("the install under way shown: %d", n)
	}
	// A job begun during the install: the restart once it ends
	f.restarted, f.flashBusy, f.bios = nil, true, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{})
	f.now = at(25, 18, 20)
	r.Step()
	f.now = at(25, 18, 21)
	r.Step()
	if f.flashes != 5 || len(f.restarted) != 0 {
		t.Fatalf("a job begun during the install: %d %q", f.flashes, f.restarted)
	}
	f.busy, f.flashBusy = false, false
	f.now = at(25, 18, 22)
	r.Step()
	if f.flashes != 5 || len(f.restarted) != 1 || !strings.Contains(f.restarted[0], "install ran") {
		t.Fatalf("its job ended: %d %q", f.flashes, f.restarted)
	}
	// Nobody signed in at its start, a person signed in during the install: the short notice first, not to be
	// postponed, its end the restart
	f.restarted, f.shown, f.flashIn, f.bios = nil, nil, true, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{})
	f.now = at(25, 18, 30)
	r.Step()
	if f.flashes != 6 || len(f.restarted) != 0 {
		t.Fatalf("signed in during the install: %d %q", f.flashes, f.restarted)
	}
	f.now = at(25, 18, 31)
	r.Step()
	if len(f.shown) != 1 || !f.shown[0].Deadline.IsZero() || !f.shown[0].RestartAt.Equal(at(25, 18, 36)) || !r.record().Final ||
		!f.shown[0].BIOS || !f.shown[0].Final {
		t.Fatalf("its short notice: %+v", f.shown)
	}
	f.now, f.choice = at(25, 18, 32), Choice1h // no postponing it
	r.Step()
	f.now = at(25, 18, 35)
	r.Step()
	if len(f.restarted) != 0 || len(f.shown) != 1 {
		t.Fatalf("its short notice postponed: %q", f.restarted)
	}
	f.now = at(25, 18, 36)
	r.Step()
	if len(f.restarted) != 1 || r.record().Final {
		t.Fatalf("its short notice's end: %q", f.restarted)
	}
	f.flashIn = false
	// "Restart now" chosen, the computer asleep through the install (longer than it may take): the short notice
	f.restarted, f.shown, f.bios = nil, nil, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{})
	f.now = at(25, 18, 40)
	r.Step()
	f.now, f.choice, f.flashTook = at(25, 18, 41), ChoiceNow, 3*time.Hour
	r.Step()
	f.flashTook = 0
	if len(f.restarted) != 0 || len(f.shown) != 1 {
		t.Fatalf("asleep through the install: %q %+v", f.restarted, f.shown)
	}
	f.now = at(25, 21, 42)
	r.Step()
	// "Restart now" on it: at once
	f.now, f.choice = at(25, 21, 43), ChoiceNow
	r.Step()
	if len(f.shown) != 2 || !f.shown[1].Deadline.IsZero() || len(f.restarted) != 1 {
		t.Fatalf("restart now on its short notice: %+v %q", f.shown, f.restarted)
	}
	// Its install ran, its restart failed, nobody signed in: tried again at once, outside the window too, without
	// a notice, not installed again
	f.signedIn, f.failRst, f.restarted, f.shown = false, errors.New("access denied"), nil, nil
	f.bios = BIOSUpdateWait{Flashed: true}
	r.save(restartRecord{})
	f.now = at(26, 12, 0)
	r.Step()
	f.failRst = nil
	f.now = at(26, 12, 1)
	r.Step()
	if f.flashes != 7 || len(f.restarted) != 1 || len(f.shown) != 0 {
		t.Fatalf("its restart failed: %d %q %+v", f.flashes, f.restarted, f.shown)
	}
	// Found to have run (the agent's run before ended during it), another notice under way, a person signed in:
	// that notice closed, the short one; its end long gone (the computer asleep): shown again
	f.bios, f.signedIn, f.shown = BIOSUpdateWait{Flashed: true}, true, nil
	r.save(restartRecord{NoticeAt: at(26, 12, 5), RestartAt: at(26, 12, 20)})
	f.ended, f.now = 0, at(26, 12, 6)
	r.Step()
	if f.ended != 1 || len(f.shown) != 1 || len(f.restarted) != 1 || !r.record().Final {
		t.Fatalf("another notice under way: %d %+v %q", f.ended, f.shown, f.restarted)
	}
	f.now = at(26, 15, 0)
	r.Step()
	if len(f.shown) != 2 || len(f.restarted) != 1 {
		t.Fatalf("its end long gone: %+v %q", f.shown, f.restarted)
	}
	f.now = at(26, 18, 0) // slept through again: not shown a third time
	r.Step()
	if len(f.shown) != 2 || len(f.restarted) != 2 || !strings.Contains(f.restarted[1], "shown again already") ||
		f.flashRsts != 7 {
		t.Fatalf("its end slept through twice: %+v %q %d", f.shown, f.restarted, f.flashRsts)
	}
	// Cleared during its short notice, nothing else needing a restart: that notice closed once, its record clean
	f.bios, f.ended, f.shown = BIOSUpdateWait{Flashed: true}, 0, nil
	f.now = at(26, 19, 0)
	r.Step()
	f.bios = BIOSUpdateWait{}
	for _, m := range []int{1, 2} {
		f.now = at(26, 19, m)
		r.Step()
	}
	if rec := r.record(); len(f.shown) != 1 || f.ended != 1 || !rec.NoticeAt.IsZero() || rec.Final {
		t.Fatalf("cleared during its short notice: %+v %d %+v", f.shown, f.ended, rec)
	}
	// Past the deadline, its notice shown again already, its end slept through: installed at once, but the short
	// notice first (that end wasn't seen)
	n := f.flashes
	f.restarted, f.shown, f.bios = nil, nil, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{NeededSince: at(1, 12, 0), NoticeAt: at(18, 19, 0), RestartAt: at(18, 19, 15),
		AgainAt: at(18, 18, 30)})
	f.now = at(18, 21, 0)
	r.Step()
	if f.flashes != n+1 || len(f.restarted) != 0 {
		t.Fatalf("its end slept through: %d %q", f.flashes, f.restarted)
	}
	f.now = at(18, 21, 1)
	r.Step()
	if len(f.shown) != 1 || !f.shown[0].Deadline.IsZero() || len(f.restarted) != 0 {
		t.Fatalf("its end slept through, the short notice: %+v %q", f.shown, f.restarted)
	}
	f.now = at(18, 21, 6)
	r.Step()
	if len(f.restarted) != 1 {
		t.Fatalf("its end slept through, restarted: %q", f.restarted)
	}
}

func TestRestarterBIOSAtOnce(t *testing.T) {
	friday := verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"} // 2026-12-04 is a Friday
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, warsaw) }
	// Asked for at once on Tuesday 10:00: the notice after the first minutes, outside the window (its deadline a week
	// on: a postponement to the next window not cut short)
	f := &fakeRestart{now: at(1, 10, 1), signedIn: true, flashOK: true, bios: BIOSUpdateWait{Waiting: true, At: at(1, 10, 0)},
		m: &verify.ComputerMaintenance{Restart: true, NoticeMinutes: 15, DeadlineDays: 7, Window: friday}}
	r := newRestarter(t, f)
	r.Step()
	if len(f.shown) != 0 {
		t.Fatal("a notice in the first minutes")
	}
	f.now = at(1, 10, 6)
	r.Step()
	if len(f.shown) != 1 || !f.shown[0].NextWindow.Equal(at(4, 18, 0)) {
		t.Fatalf("at once: %+v", f.shown)
	}
	// Postponed to the next window: nothing until Friday's
	f.now, f.choice = at(1, 10, 7), ChoiceNext
	r.Step()
	if rec := r.record(); !rec.PostponedUntil.Equal(at(4, 18, 0)) {
		t.Fatalf("to the next window: %+v", rec)
	}
	for _, d := range []int{2, 3} {
		f.now = at(d, 12, 0)
		r.Step()
	}
	if len(f.shown) != 1 {
		t.Fatalf("shown outside the window after the next one was chosen: %+v", f.shown)
	}
	f.now = at(4, 18, 5)
	r.Step()
	if len(f.shown) != 2 {
		t.Fatalf("Friday's window: %+v", f.shown)
	}
	f.now, f.choice = at(4, 18, 6), ChoiceNow
	r.Step()
	if f.flashes != 1 || len(f.restarted) != 1 {
		t.Fatalf("restart now: %d %q", f.flashes, f.restarted)
	}

	// Asked for at once after a window: after the next window began it is a window's as any (Saturday isn't one)
	f.bios, f.shown = BIOSUpdateWait{Waiting: true, At: at(4, 23, 0)}, nil
	r.save(restartRecord{})
	f.now = at(5, 12, 0)
	r.Step()
	if len(f.shown) != 1 {
		t.Fatalf("at once, the day after: %+v", f.shown)
	}
	r.save(restartRecord{})
	f.ended, f.shown = 0, nil
	f.now = at(12, 12, 0) // past the first window after it (Friday 11th)
	r.Step()
	if len(f.shown) != 0 {
		t.Fatalf("at once, after the next window: %+v", f.shown)
	}
	f.signedIn, f.restarted = false, nil // nobody signed in: no notice to fit, still nothing outside the window
	r.Step()
	if len(f.restarted) != 0 || f.flashes != 1 {
		t.Fatalf("at once, after the next window, nobody signed in: %q", f.restarted)
	}
}

// Firmware Windows staged waiting for a restart (v1.4, part 33d-2b-2, decided 2026-12-23): the restart for it as its
// notice said, the maintenance's restart off too, not counted as the BIOS update's; a person who didn't see the
// notice end, or a run begun during it: none, its notice again in the next window.
func TestRestarterBIOSWindowsFirst(t *testing.T) {
	friday := verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"} // 2026-12-04 is a Friday
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, warsaw) }
	f := &fakeRestart{now: at(4, 18, 0), signedIn: true, flashWin: true, bios: BIOSUpdateWait{Waiting: true},
		m: &verify.ComputerMaintenance{Restart: false, NoticeMinutes: 15, DeadlineDays: 3, Window: friday}}
	r := newRestarter(t, f)
	r.Step()
	f.now = at(4, 18, 5)
	r.Step()
	if len(f.shown) != 1 || !f.shown[0].BIOS {
		t.Fatalf("the BIOS update's notice: %+v", f.shown)
	}
	f.now, f.choice = at(4, 18, 6), ChoiceNow
	r.Step()
	if f.flashes != 1 || len(f.restarted) != 1 || !strings.Contains(f.restarted[0], "for what the BIOS update waits for") ||
		f.flashRsts != 1 || !r.record().LastRestart.Equal(at(4, 18, 6)) {
		t.Fatalf("restart now: %d %q %d %+v", f.flashes, f.restarted, f.flashRsts, r.record())
	}
	// Nobody signed in: restarted at once
	f.restarted, f.signedIn, f.bios = nil, false, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{})
	f.now = at(11, 18, 10)
	r.Step()
	if f.flashes != 2 || len(f.restarted) != 1 {
		t.Fatalf("nobody signed in: %d %q", f.flashes, f.restarted)
	}
	// A person signed in during the install, its notice not seen: no restart, its notice in the next window
	f.restarted, f.flashIn, f.bios = nil, true, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{})
	f.now = at(18, 18, 10)
	r.Step()
	if rec := r.record(); f.flashes != 3 || len(f.restarted) != 0 || !rec.NoticeAt.IsZero() || f.bios.Tried.IsZero() {
		t.Fatalf("signed in during the install: %d %q %+v", f.flashes, f.restarted, rec)
	}
	f.flashIn = false
	// A job begun during the install: none either
	f.restarted, f.signedIn, f.flashBusy, f.bios = nil, false, true, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{})
	f.now = at(25, 18, 10)
	r.Step()
	if f.flashes != 4 || len(f.restarted) != 0 {
		t.Fatalf("a job begun during the install: %d %q", f.flashes, f.restarted)
	}
	f.busy, f.flashBusy = false, false
	// Windows' updates needing the restart too, the notice's end not seen: not restarted for the firmware, their
	// restart's deadline kept
	needed := at(29, 9, 0)
	f.restarted, f.flashIn, f.bios = nil, true, BIOSUpdateWait{Waiting: true}
	f.m.Restart, f.needed = true, true
	r.save(restartRecord{NeededSince: needed})
	f.now = at(1, 18, 10).AddDate(0, 1, 0) // a Friday
	r.Step()
	if rec := r.record(); f.flashes != 5 || len(f.restarted) != 0 || !rec.NeededSince.Equal(needed) {
		t.Fatalf("Windows' updates needing it too: %d %q %+v", f.flashes, f.restarted, rec)
	}
	// Then theirs alone: no BIOS update's notice nor install again in this window, their own notice
	f.flashIn, f.shown = false, nil
	f.now = f.now.Add(time.Minute)
	r.Step()
	if len(f.shown) != 1 || f.shown[0].BIOS || f.flashes != 5 {
		t.Fatalf("theirs alone: %+v %d", f.shown, f.flashes)
	}
}
