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
	if len(f.shown) != 1 || f.shown[0].Deadline.IsZero() {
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
	f.now, f.choice = at(4, 19, 7), ChoiceNow
	r.Step()
	if f.flashes != 1 || len(f.restarted) != 1 || !strings.Contains(f.restarted[0], "the BIOS update installed") {
		t.Fatalf("restart now: %d %q", f.flashes, f.restarted)
	}

	// Its install not done (refused, failed, on battery) and nothing else needs the restart: none, its record cleared
	f.restarted, f.shown, f.flashOK, f.bios = nil, nil, false, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{})
	f.now = at(11, 18, 10)
	r.Step()
	f.now = at(11, 18, 25)
	r.Step()
	if rec := r.record(); f.flashes != 2 || len(f.restarted) != 0 || rec != (restartRecord{}) {
		t.Fatalf("not installed: %d %q %+v", f.flashes, f.restarted, rec)
	}
	// ... but with Windows waiting for one too (the maintenance's restart on), the restart comes
	f.m.Restart, f.needed = true, true
	r.save(restartRecord{})
	f.now = at(18, 18, 10)
	r.Step()
	f.now = at(18, 18, 25)
	r.Step()
	if f.flashes != 3 || len(f.restarted) != 1 || strings.Contains(f.restarted[0], "BIOS") {
		t.Fatalf("Windows' restart: %d %q", f.flashes, f.restarted)
	}
	f.m.Restart, f.needed = false, false

	// Nobody signed in: installed, restarted at once
	f.restarted, f.flashOK, f.signedIn, f.bios = nil, true, false, BIOSUpdateWait{Waiting: true}
	r.save(restartRecord{})
	f.now = at(25, 18, 10)
	r.Step()
	if f.flashes != 4 || len(f.restarted) != 1 {
		t.Fatalf("nobody signed in: %d %q", f.flashes, f.restarted)
	}
	// Installed, its restart failed: still needed, not installed again
	f.signedIn, f.failRst = true, errors.New("access denied")
	f.bios = BIOSUpdateWait{Flashed: true}
	r.save(restartRecord{})
	f.now = at(25, 18, 30)
	r.Step()
	f.now = at(25, 18, 46)
	r.Step()
	if f.flashes != 4 || r.record().NeededSince.IsZero() {
		t.Fatalf("its restart failed: %d %+v", f.flashes, r.record())
	}
	f.failRst = nil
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
