package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/lechup/wmanager/agent/internal/firmware"
)

// The job's mark (v1.4, part 33d-2): fetched only with one, waiting for the restart's notice on mains power,
// installed at its end, done once the computer restarted (Windows' volatile mark gone, else its start's time); an
// install failing, or cut short with the agent, restarts too; a mark dropped when there is none newer, the install is
// refused or doesn't start, it is cleared, or it waited too long; kept when the fetch fails or the computer is on
// battery (its window tried); nothing started during the agent's update or once the service stops.
func TestBIOSUpdateMark(t *testing.T) {
	m := newMakers(t)
	const cat = "https://downloads.dell.com/catalog/CatalogPC.cab"
	body := "a Dell BIOS"
	m.set(cat, dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.exe", body, len(body)))
	m.set("https://downloads.dell.com/FOLDER4/1/Latitude_5X90_1.41.0.exe", body)
	c := firmware.Computer{Maker: firmware.Dell, SKU: "0816", BIOS: "1.38.0"}
	a, _, _ := biosUpdateAgent(t, m, &c)
	now := time.Date(2026, 12, 22, 18, 0, 0, 0, time.UTC)
	booted := now.Add(-time.Hour)
	marked, markErr := false, error(nil) // Windows' volatile mark; a restart takes it away
	mains, mainsErr := true, error(nil)
	a.Clock = func() time.Time { return now }
	a.BootedAt = func() time.Time { return booted }
	a.MarkBoot = func() error {
		if markErr == nil {
			marked = true
		}
		return markErr
	}
	a.BootMarked = func() (bool, error) { return marked, nil }
	a.OnMains = func() (bool, error) { return mains, mainsErr }
	var installed []BIOSUpdate
	code, out, runErr := 0, "", error(nil)
	var stopDuring context.CancelFunc // the service stopping during the install
	a.RunBIOSInstall = func(ctx context.Context, u BIOSUpdate) (int, string, error) {
		installed = append(installed, u)
		if rec := a.BIOSUpdateStatus(); rec.InstallingAt.IsZero() || rec.BootKey != (markErr == nil) || !a.BIOSInstalling() {
			t.Errorf("installing, its record: %+v", rec)
		}
		if stopDuring != nil {
			stopDuring()
		}
		if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
			t.Errorf("the install's time: %v %v", ok, ctx.Err())
		}
		return code, out, runErr
	}
	dir := filepath.Join(a.Dir, BIOSUpdateDir)

	// No mark: nothing fetched, nothing waiting, nothing installed
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || rec.Marked() || len(m.take()) != 0 {
		t.Fatalf("without a mark: %+v, %v", rec, err)
	}
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{}) || a.FlashBIOS(t.Context()) != BIOSUnchanged || len(installed) != 0 {
		t.Fatalf("without a mark: %+v", w)
	}
	// Marked for the window, fetched at its start: waiting, on mains power only
	if rec, err := a.MarkBIOSUpdate(false); err != nil || !rec.MarkedAt.Equal(now) || !rec.At.IsZero() {
		t.Fatalf("marked: %+v, %v", rec, err)
	}
	rec, err := a.FetchMarkedBIOSUpdate(t.Context())
	if err != nil || rec.Fetched == nil || rec.Fetched.Version != "1.41.0" || !strings.HasPrefix(rec.Outcome, "fetched 1.41.0") {
		t.Fatalf("fetched: %+v, %v", rec, err)
	}
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Waiting: true}) {
		t.Fatalf("waiting: %+v", w)
	}
	// Fetched before, its file there: the window's fetch keeps it, nothing downloaded again
	m.take()
	if again, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || len(m.take()) != 0 || again.Outcome != rec.Outcome ||
		!again.FetchedAt.Equal(rec.FetchedAt) {
		t.Fatalf("fetched again: %+v, %v", again, err)
	}
	// Its battery low (BIOSPower, OnMains when not given): not waiting; once waiting, only mains power asked (a
	// charge held about the threshold doesn't end its notice)
	a.BIOSPower = func() (bool, error) { return false, nil }
	if w := a.BIOSWaiting(); !w.Waiting {
		t.Error("waiting ended by its battery's charge")
	}
	mains = false
	if w := a.BIOSWaiting(); w.Waiting {
		t.Error("waiting on battery")
	}
	mains = true
	if w := a.BIOSWaiting(); w.Waiting {
		t.Error("waiting with its battery low")
	}
	a.BIOSPower = nil
	mains = false
	if w := a.BIOSWaiting(); w.Waiting {
		t.Error("waiting on battery")
	}
	if w := a.BIOSWaiting(); !w.OffMains || w.Waiting {
		t.Errorf("off mains power, not said: %+v", w)
	}
	a.BIOSOffMains() // (part 33d-3c-2: the Restarter, in a window it passes so)
	if rec := a.BIOSUpdateStatus(); rec.Outcome != "its notice waits: off mains power, or its battery under 50%, found in its window (it comes once they are back, in this window or the next)" ||
		rec.State().State != "fetched" {
		t.Errorf("off mains power, recorded: %+v", rec)
	}
	mains, mainsErr = true, errors.New("no power status")
	if w := a.BIOSWaiting(); w.Waiting || w.OffMains {
		t.Error("waiting with the power unknown, or said off mains")
	}
	mainsErr = nil
	// The agent's own update under way, the service stopping: not tried, nothing recorded
	a.biosFlash.Lock()
	if a.FlashBIOS(t.Context()) != BIOSNotTried || len(installed) != 0 {
		t.Fatal("installed during the agent's update")
	}
	a.biosFlash.Unlock()
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if a.FlashBIOS(stopped) != BIOSNotTried || len(installed) != 0 || !a.BIOSUpdateStatus().InstallingAt.IsZero() {
		t.Fatal("installed with the service stopping")
	}
	// On battery at the install (its battery low, the script says): changed nothing, kept, its window tried
	code, out = BIOSNextWindow, "not installed, its battery at 30%, under 50%: its notice again in the next window"
	if a.FlashBIOS(t.Context()) != BIOSUnchanged || len(installed) != 1 || !a.BIOSUpdateStatus().Marked() ||
		a.BIOSUpdateStatus().Fetched == nil || a.BIOSUpdateStatus().Outcome != out {
		t.Fatalf("on battery: %+v", a.BIOSUpdateStatus())
	}
	out = ""
	if p := installed[0]; p.Program != filepath.Join(dir, "Latitude_5X90_1.41.0.exe") || p.Arguments != "/s /l="+dir+`\dup.log` {
		t.Errorf("the install's: %+v", p)
	}
	if w, rec := a.BIOSWaiting(), a.BIOSUpdateStatus(); w != (BIOSUpdateWait{Waiting: true, Tried: now}) ||
		!rec.InstallingAt.IsZero() || a.BIOSInstalling() {
		t.Fatalf("on battery, waiting: %+v %+v", w, rec)
	}
	// Installed, the service stopping during it (not ended by it): waiting for the restart, not installed again,
	// nothing fetched meanwhile; Windows' start told by its volatile mark, whatever its start's time says
	// (what the install said kept with it: Windows Update's device firmware)
	code, out = 0, "installed 1.41.0 (dell's exit code 2)\r\nWindows Update's device firmware installed: Dock firmware"
	stopped, stopDuring = context.WithCancel(t.Context())
	if a.FlashBIOS(stopped) != BIOSRan || a.FlashBIOS(t.Context()) != BIOSRan || len(installed) != 2 {
		t.Fatalf("installed: %d", len(installed))
	}
	stopDuring = nil
	if rec := a.BIOSUpdateStatus(); !rec.TriedAt.IsZero() || !rec.BootKey ||
		rec.Outcome != "installed 1.41.0: restarting (installed 1.41.0 (dell's exit code 2)\r\nWindows Update's device firmware installed: Dock firmware)" {
		t.Fatalf("installed: %+v", rec)
	}
	out = ""
	booted = now.Add(time.Minute) // a start's time after it (the clock): the mark still there
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Flashed: true}) {
		t.Fatalf("installed, not restarted: %+v", w)
	}
	m.take()
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || rec.FlashedAt.IsZero() || len(m.take()) != 0 {
		t.Fatalf("fetched while waiting for the restart: %+v, %v", rec, err)
	}
	// Restarted after it (the mark gone; its start's time before it: the clock set back by the flash): done, the
	// mark and the folder gone
	marked, booted = false, now.Add(-2*time.Hour)
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{}) {
		t.Fatalf("after the restart: %+v", w)
	}
	if rec := a.BIOSUpdateStatus(); rec.Marked() || !rec.FlashedAt.IsZero() || rec.BootKey || rec.Outcome != "installed 1.41.0, the computer restarted after it" {
		t.Fatalf("done: %+v", rec)
	}
	if s := a.BIOSUpdateStatus().State(); s.State != "installed" || s.Version != "1.41.0" { // (part 33d-3c-2)
		t.Errorf("done, its state: %+v", s)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder kept: %v", err)
	}

	// Asked for at once; refused, or not started: changed nothing, the mark dropped; failed (another code, an
	// error, its time up): the restart too, in case it staged something, the mark dropped after it
	notRun := fmt.Errorf("%w: the payload's script: not there", ErrBIOSInstallNotRun)
	for _, x := range []struct {
		code    int
		out     string
		err     error
		flash   BIOSFlash
		outcome string
	}{
		{BIOSRefused, "the BIOS has an administrator password", nil, BIOSUnchanged, "not installed: the BIOS has an administrator password"},
		{-1, "", notRun, BIOSUnchanged, "not installed: " + notRun.Error()},
		{3, "Soft dependency error", nil, BIOSRan, "the install failed (exit code 3): Soft dependency error; restarting, in case it staged something"},
		{-1, "", errors.New("context deadline exceeded"), BIOSRan, "the install failed (context deadline exceeded): ; restarting, in case it staged something"},
	} {
		now = now.Add(time.Hour)
		if rec, err := a.MarkBIOSUpdate(true); err != nil || !rec.At.Equal(now) {
			t.Fatalf("at once: %+v, %v", rec, err)
		}
		if _, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil {
			t.Fatal(err)
		}
		if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Waiting: true, At: now}) {
			t.Fatalf("at once, waiting: %+v", w)
		}
		code, out, runErr = x.code, x.out, x.err
		if f := a.FlashBIOS(t.Context()); f != x.flash {
			t.Fatalf("%d: %v", x.code, f)
		}
		if rec := a.BIOSUpdateStatus(); rec.Marked() != (x.flash == BIOSRan) || rec.Outcome != x.outcome {
			t.Errorf("%d: %+v", x.code, rec)
		}
		if x.flash == BIOSRan {
			if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Flashed: true, At: now}) {
				t.Fatalf("%d: %+v", x.code, w)
			}
			marked = false
			if w, rec := a.BIOSWaiting(), a.BIOSUpdateStatus(); w != (BIOSUpdateWait{}) || rec.Marked() ||
				rec.Outcome != "the computer restarted after the install; "+x.outcome {
				t.Fatalf("%d, restarted: %+v %+v", x.code, w, rec)
			}
		}
		if s := a.BIOSUpdateStatus().State(); s.State != "dropped" || s.Version != "" {
			t.Errorf("%d, its state: %+v", x.code, s)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%d: the folder kept: %v", x.code, err)
		}
	}
	code, out, runErr = 0, "", nil
	a.MarkBIOSUpdate(false)
	a.FetchMarkedBIOSUpdate(t.Context())
	os.RemoveAll(dir)
	if w := a.BIOSWaiting(); w.Waiting {
		t.Error("waiting without its file")
	}
	m.take()
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || len(m.take()) == 0 || !a.BIOSWaiting().Waiting {
		t.Fatalf("its file gone, fetched again: %+v, %v", rec, err)
	}

	// The fetch failing (its file gone) keeps the mark; none newer drops it; cleared drops it
	os.RemoveAll(dir)
	m.set(cat, "status:500")
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err == nil || !rec.Marked() || rec.Fetched != nil ||
		!strings.HasPrefix(rec.Outcome, "not fetched (tried again in the next window)") {
		t.Fatalf("not fetched: %+v, %v", rec, err)
	}
	m.set(cat, dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.exe", body, len(body)))
	c.BIOS = "1.41.0"
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || rec.Marked() ||
		rec.Outcome != "its maker's catalog lists none newer than 1.41.0" {
		t.Fatalf("none newer: %+v, %v", rec, err)
	}
	c.BIOS = "1.38.0"
	a.MarkBIOSUpdate(false)
	if err := a.ClearBIOSUpdate(); err != nil || a.BIOSUpdateStatus().Marked() || a.BIOSUpdateStatus().Outcome != "cleared" {
		t.Fatalf("cleared: %+v, %v", a.BIOSUpdateStatus(), err)
	}
	// Another maker: dropped
	c = firmware.Computer{BIOS: "1.0"}
	a.MarkBIOSUpdate(false)
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || rec.Marked() || !strings.Contains(rec.Outcome, "no maker's catalog") {
		t.Fatalf("another maker: %+v, %v", rec, err)
	}
	// Waited too long (a fetch failing window after window): dropped, said
	c = firmware.Computer{Maker: firmware.Dell, SKU: "0816", BIOS: "1.38.0"}
	a.MarkBIOSUpdate(false)
	a.FetchMarkedBIOSUpdate(t.Context())
	now = now.Add(BIOSMarkDays*24*time.Hour + time.Minute)
	if w := a.BIOSWaiting(); w.Waiting {
		t.Error("waiting past its days")
	}
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || rec.Marked() || !strings.HasPrefix(rec.Outcome, "dropped: not installed in 30 days") {
		t.Fatalf("too long: %+v, %v", rec, err)
	}

	// Marked again while an install waits for the restart: the new mark kept after it (Windows' volatile mark not
	// made: its start's time)
	now = now.Add(time.Hour)
	a.MarkBIOSUpdate(false)
	a.FetchMarkedBIOSUpdate(t.Context())
	booted, markErr = now.Add(-time.Hour), errors.New("access denied")
	if a.FlashBIOS(t.Context()) != BIOSRan || a.BIOSUpdateStatus().BootKey {
		t.Fatalf("not installed: %+v", a.BIOSUpdateStatus())
	}
	now = now.Add(time.Minute)
	a.MarkBIOSUpdate(false)
	if w := a.BIOSWaiting(); !w.Flashed {
		t.Fatalf("not restarted: %+v", w)
	}
	booted = now.Add(time.Minute)
	a.BIOSWaiting()
	if rec := a.BIOSUpdateStatus(); !rec.Marked() || !rec.FlashedAt.IsZero() {
		t.Fatalf("a mark after the install: %+v", rec)
	}
	// Its start not told apart (no volatile mark, the clock set back): taken as restarted after the restarts
	// started for it, not one after each start
	a.FetchMarkedBIOSUpdate(t.Context())
	booted = now.Add(-time.Hour)
	if a.FlashBIOS(t.Context()) != BIOSRan {
		t.Fatal("not installed")
	}
	for i := 0; i < BIOSRestartsMax; i++ {
		if w := a.BIOSWaiting(); !w.Flashed {
			t.Fatalf("restart %d: %+v", i, w)
		}
		a.BIOSRestartStarted()
	}
	if w, rec := a.BIOSWaiting(), a.BIOSUpdateStatus(); w != (BIOSUpdateWait{}) || rec.Restarts != 0 ||
		!strings.HasPrefix(rec.Outcome, "taken as restarted after 2 restarts started for it") {
		t.Fatalf("its start not told apart: %+v %+v", w, rec)
	}
	// Cleared while an install waits for its restart: forgotten (an administrator's way out)
	markErr = nil
	a.MarkBIOSUpdate(false)
	a.FetchMarkedBIOSUpdate(t.Context())
	if a.FlashBIOS(t.Context()) != BIOSRan {
		t.Fatal("not installed")
	}
	if err := a.ClearBIOSUpdate(); err != nil || a.BIOSWaiting() != (BIOSUpdateWait{}) || !a.BIOSUpdateStatus().FlashedAt.IsZero() {
		t.Fatalf("cleared after the install: %+v, %v", a.BIOSUpdateStatus(), err)
	}

	// An install cut short (the agent ended during it, its job object ending it): taken as maybe done, the restart
	// at once, not installed or fetched again; the computer restarted, said
	a.MarkBIOSUpdate(false)
	a.FetchMarkedBIOSUpdate(t.Context())
	rec = a.BIOSUpdateStatus()
	rec.InstallingAt, rec.BootKey, marked = now, true, true
	if err := write(a.Dir, BIOSUpdateFile, rec); err != nil {
		t.Fatal(err)
	}
	n := len(installed)
	m.take()
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Flashed: true}) || a.FlashBIOS(t.Context()) != BIOSRan || len(installed) != n {
		t.Fatalf("cut short: %+v", w)
	}
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || len(m.take()) != 0 || rec.InstallingAt.IsZero() {
		t.Fatalf("cut short, fetched: %+v, %v", rec, err)
	}
	marked = false
	if w, rec := a.BIOSWaiting(), a.BIOSUpdateStatus(); w != (BIOSUpdateWait{}) || rec.Marked() || !rec.InstallingAt.IsZero() ||
		!strings.HasPrefix(rec.Outcome, "the install was cut short") {
		t.Fatalf("cut short, restarted: %+v %+v", w, rec)
	}
	// Its output's tail, whole characters
	if s := tail(strings.Repeat("ż", 200), 301); !utf8.ValidString(s) || len(s) > 301 || len(s) < 299 {
		t.Errorf("its tail: %d %q", len(s), s)
	}
	// A record unreadable: none
	os.WriteFile(filepath.Join(a.Dir, BIOSUpdateFile), []byte("{"), 0o600)
	if rec := a.BIOSUpdateStatus(); rec.Marked() {
		t.Errorf("unreadable: %+v", rec)
	}
}

// Firmware Windows staged waiting for a restart (v1.4, part 33d-2b-2, decided 2026-12-23): nothing installed, the
// restart for it, the mark and the file kept, its notice in the next window; the BIOS read again then: unchanged, kept;
// changed (Windows' own installed), fetched again, the catalog judging it.
func TestBIOSUpdateWindowsFirst(t *testing.T) {
	m := newMakers(t)
	const cat = "https://downloads.dell.com/catalog/CatalogPC.cab"
	body := "a Dell BIOS"
	m.set(cat, dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.exe", body, len(body)))
	m.set("https://downloads.dell.com/FOLDER4/1/Latitude_5X90_1.41.0.exe", body)
	c := firmware.Computer{Maker: firmware.Dell, SKU: "0816", BIOS: "1.38.0"}
	a, _, _ := biosUpdateAgent(t, m, &c)
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	a.Clock = func() time.Time { return now }
	said := `not installed, firmware Windows staged waits for a restart (System Firmware (UEFI\RES_{A}))`
	first := said + ": the restart for it (none while a run is under way or the notice's end wasn't seen), its notice again in the next window"
	a.RunBIOSInstall = func(context.Context, BIOSUpdate) (int, string, error) { return BIOSWindowsFirst, said, nil } // said as it is then
	if _, err := a.MarkBIOSUpdate(false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f := a.FlashBIOS(t.Context()); f != BIOSWindowsRestart {
		t.Fatalf("Windows' first: %v", f)
	}
	rec := a.BIOSUpdateStatus()
	if !rec.Marked() || rec.Fetched == nil || !rec.TriedAt.Equal(now) || !rec.ran().IsZero() || rec.BootKey ||
		rec.Outcome != first || !regular(rec.Fetched.Program) || rec.WindowsFirst != said || !rec.WindowsFirstAt.Equal(now) {
		t.Fatalf("Windows' first, its record: %+v", rec)
	}
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Waiting: true, Tried: now}) {
		t.Fatalf("Windows' first, waiting: %+v", w)
	}
	// The next window, the BIOS as it was: kept, not fetched again
	program := rec.Fetched.Program
	m.set("https://downloads.dell.com/FOLDER4/1/Latitude_5X90_1.41.0.exe", "")
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || rec.Fetched == nil || rec.Fetched.Program != program ||
		!rec.TriedAt.Equal(now) {
		t.Fatalf("the BIOS as it was: %+v, %v", rec, err)
	}
	// Windows' own installed at the restart: fetched again, none newer, the mark dropped
	c.BIOS = "1.41.0"
	rec, err := a.FetchMarkedBIOSUpdate(t.Context())
	if err != nil || rec.Marked() || rec.Fetched != nil || rec.Outcome != "its maker's catalog lists none newer than 1.41.0" {
		t.Fatalf("Windows' own installed: %+v, %v", rec, err)
	}
	// Still waiting after the restart for it (a capsule its firmware won't take): the mark dropped, no restart again;
	// not before the agent's own restart for it (another restart, the same; none: a later window's), nor for another
	c.BIOS = "1.38.0"
	m.set("https://downloads.dell.com/FOLDER4/1/Latitude_5X90_1.41.0.exe", body)
	if _, err := a.MarkBIOSUpdate(false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil {
		t.Fatal(err)
	}
	booted := now.Add(-time.Hour)
	a.BootedAt = func() time.Time { return booted }
	flash := func(want BIOSFlash, what string) BIOSUpdateRecord {
		t.Helper()
		now = now.Add(7 * 24 * time.Hour)
		if f := a.FlashBIOS(t.Context()); f != want {
			t.Fatalf("%s: %v %+v", what, f, a.BIOSUpdateStatus())
		}
		return a.BIOSUpdateStatus()
	}
	if rec := flash(BIOSWindowsRestart, "found"); !rec.WindowsFirstAt.Equal(now) || !rec.WindowsRestartAt.IsZero() {
		t.Fatalf("found: %+v", rec)
	}
	if rec := flash(BIOSWindowsRestart, "again, not restarted"); !rec.WindowsFirstAt.Equal(now) {
		t.Fatalf("again, not restarted: %+v", rec)
	}
	booted = now.Add(time.Minute) // restarted by the person, not for it
	if rec := flash(BIOSWindowsRestart, "again, restarted by the person"); !rec.WindowsFirstAt.Equal(now) {
		t.Fatalf("again, restarted by the person: %+v", rec)
	}
	a.BIOSRestartStarted() // the agent's restart for it
	if rec := a.BIOSUpdateStatus(); !rec.WindowsRestartAt.Equal(now) || rec.Restarts != 0 {
		t.Fatalf("the agent's restart for it: %+v", rec)
	}
	// The agent's restart recorded, Windows not started since (it didn't come): not dropped, its restart forgotten
	if rec := flash(BIOSWindowsRestart, "the agent's restart, not started since"); !rec.WindowsRestartAt.IsZero() {
		t.Fatalf("the agent's restart, not started since: %+v", rec)
	}
	a.BIOSRestartStarted()
	booted = now.Add(time.Minute)
	said = `not installed, firmware Windows staged waits for a restart (Device Firmware (UEFI\RES_{B}))`
	if rec := flash(BIOSWindowsRestart, "another after it"); rec.WindowsFirst != said || !rec.WindowsRestartAt.IsZero() {
		t.Fatalf("another after it: %+v", rec)
	}
	a.BIOSRestartStarted()
	booted = now.Add(time.Minute)
	if rec := flash(BIOSUnchanged, "the same after it"); rec.Marked() || rec.Fetched != nil || !rec.WindowsFirstAt.IsZero() ||
		rec.WindowsFirst != "" || rec.Outcome != "dropped: "+said+", still after the restart for it" {
		t.Fatalf("the same after it: %+v", rec)
	}
	// A new mark forgets it
	rec = a.BIOSUpdateStatus()
	rec.WindowsFirstAt, rec.WindowsFirst, rec.WindowsRestartAt = now, said, now
	if err := write(a.Dir, BIOSUpdateFile, rec); err != nil {
		t.Fatal(err)
	}
	if rec, err := a.MarkBIOSUpdate(false); err != nil || !rec.WindowsFirstAt.IsZero() || rec.WindowsFirst != "" ||
		!rec.WindowsRestartAt.IsZero() {
		t.Fatalf("a new mark: %+v, %v", rec, err)
	}
}
