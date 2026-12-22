package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/lechup/wmanager/agent/internal/firmware"
)

// The job's mark (v1.4, part 33d-2): fetched only with one, waiting for the restart's notice on mains power,
// installed at its end, done once the computer restarted (Windows' start count, else its start's time); an install
// failing, or cut short with the agent, restarts too; a mark dropped when there is none newer, the install is refused,
// it is cleared, or it waited too long; kept when the fetch fails or the computer is on battery (its window tried).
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
	boot, bootErr := uint32(7), error(nil)
	mains, mainsErr := true, error(nil)
	a.Clock = func() time.Time { return now }
	a.BootedAt = func() time.Time { return booted }
	a.BootID = func() (uint32, error) { return boot, bootErr }
	a.OnMains = func() (bool, error) { return mains, mainsErr }
	var installed []BIOSUpdate
	code, out, runErr := 0, "", error(nil)
	a.RunBIOSInstall = func(ctx context.Context, u BIOSUpdate) (int, string, error) {
		installed = append(installed, u)
		if rec := a.BIOSUpdateStatus(); rec.InstallingAt.IsZero() || bootErr == nil && rec.Boot != boot || !a.BIOSInstalling() {
			t.Errorf("installing, its record: %+v", rec)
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
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{}) || a.FlashBIOS(t.Context()) || len(installed) != 0 {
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
	mains = false
	if w := a.BIOSWaiting(); w.Waiting {
		t.Error("waiting on battery")
	}
	mains, mainsErr = true, errors.New("no power status")
	if w := a.BIOSWaiting(); w.Waiting {
		t.Error("waiting with the power unknown")
	}
	mainsErr = nil
	// The agent's own update under way: nothing installed
	a.biosFlash.Lock()
	if a.FlashBIOS(t.Context()) || len(installed) != 0 {
		t.Fatal("installed during the agent's update")
	}
	a.biosFlash.Unlock()
	// On battery at the install: kept, not installed, its window tried
	code = BIOSOnBattery
	if a.FlashBIOS(t.Context()) || len(installed) != 1 || !a.BIOSUpdateStatus().Marked() || a.BIOSUpdateStatus().Fetched == nil {
		t.Fatalf("on battery: %+v", a.BIOSUpdateStatus())
	}
	if p := installed[0]; p.Program != filepath.Join(dir, "Latitude_5X90_1.41.0.exe") || p.Arguments != "/s /l="+dir+`\dup.log` {
		t.Errorf("the install's: %+v", p)
	}
	if w, rec := a.BIOSWaiting(), a.BIOSUpdateStatus(); w != (BIOSUpdateWait{Waiting: true, Tried: now}) ||
		!rec.InstallingAt.IsZero() || a.BIOSInstalling() {
		t.Fatalf("on battery, waiting: %+v %+v", w, rec)
	}
	// Installed: waiting for the restart, not installed again, nothing fetched meanwhile; the clock set back after it
	// doesn't make it restarted (Windows' start count does)
	code = 0
	stopped, stop := context.WithCancel(t.Context())
	stop() // the service stopping: the install not ended by it
	if !a.FlashBIOS(stopped) || a.FlashBIOS(t.Context()) || len(installed) != 2 {
		t.Fatalf("installed: %d", len(installed))
	}
	if rec := a.BIOSUpdateStatus(); !rec.TriedAt.IsZero() || rec.Boot != 7 || rec.Outcome != "installed 1.41.0: restarting" {
		t.Fatalf("installed: %+v", rec)
	}
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Flashed: true}) {
		t.Fatalf("installed, not restarted: %+v", w)
	}
	booted = now.Add(time.Minute)
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Flashed: true}) {
		t.Fatalf("installed, the clock set back: %+v", w)
	}
	m.take()
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || rec.FlashedAt.IsZero() || len(m.take()) != 0 {
		t.Fatalf("fetched while waiting for the restart: %+v, %v", rec, err)
	}
	// Restarted after it: done, the mark and the folder gone
	boot = 8
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{}) {
		t.Fatalf("after the restart: %+v", w)
	}
	if rec := a.BIOSUpdateStatus(); rec.Marked() || !rec.FlashedAt.IsZero() || rec.Outcome != "installed 1.41.0, the computer restarted after it" {
		t.Fatalf("done: %+v", rec)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder kept: %v", err)
	}

	// Asked for at once; refused: the mark dropped, no restart; failed (another code, an error, its time up): the
	// restart too, in case it staged something, the mark dropped after it
	for _, x := range []struct {
		code      int
		out       string
		err       error
		restarted bool
		outcome   string
	}{
		{BIOSRefused, "the BIOS has an administrator password", nil, false, "not installed: the BIOS has an administrator password"},
		{3, "Soft dependency error", nil, true, "the install failed (exit code 3): Soft dependency error; restarting, in case it staged something"},
		{-1, "", errors.New("context deadline exceeded"), true, "the install failed (context deadline exceeded): ; restarting, in case it staged something"},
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
		if a.FlashBIOS(t.Context()) != x.restarted {
			t.Fatalf("%d: restarting %v", x.code, !x.restarted)
		}
		if rec := a.BIOSUpdateStatus(); rec.Marked() == !x.restarted || rec.Outcome != x.outcome {
			t.Errorf("%d: %+v", x.code, rec)
		}
		if x.restarted {
			if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Flashed: true, At: now}) {
				t.Fatalf("%d: %+v", x.code, w)
			}
			boot++
			if w, rec := a.BIOSWaiting(), a.BIOSUpdateStatus(); w != (BIOSUpdateWait{}) || rec.Marked() ||
				rec.Outcome != "the computer restarted after the install; "+x.outcome {
				t.Fatalf("%d, restarted: %+v %+v", x.code, w, rec)
			}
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

	// The fetch failing keeps the mark; none newer drops it; cleared drops it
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

	// Marked again while an install waits for the restart: the new mark kept after it (Windows' start count
	// unreadable: its start's time)
	now = now.Add(time.Hour)
	a.MarkBIOSUpdate(false)
	a.FetchMarkedBIOSUpdate(t.Context())
	booted, bootErr = now.Add(-time.Hour), errors.New("no BootId")
	if !a.FlashBIOS(t.Context()) || a.BIOSUpdateStatus().Boot != 0 {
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
	// An install cut short (the agent ended during it, its job object ending it): taken as maybe done, the restart
	// at once, not installed or fetched again; the computer restarted, said
	bootErr = nil
	a.FetchMarkedBIOSUpdate(t.Context())
	rec = a.BIOSUpdateStatus()
	rec.InstallingAt, rec.Boot = now, boot
	if err := write(a.Dir, BIOSUpdateFile, rec); err != nil {
		t.Fatal(err)
	}
	n := len(installed)
	m.take()
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Flashed: true}) || a.FlashBIOS(t.Context()) || len(installed) != n {
		t.Fatalf("cut short: %+v", w)
	}
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || len(m.take()) != 0 || rec.InstallingAt.IsZero() {
		t.Fatalf("cut short, fetched: %+v, %v", rec, err)
	}
	boot++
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
