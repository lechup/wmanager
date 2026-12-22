package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/firmware"
)

// The job's mark (v1.4, part 33d-2): fetched only with one, waiting for the restart's notice on mains power,
// installed at its end, done once the computer restarted; a mark dropped when there is none newer, the install is
// refused or fails, it is cleared, or it waited too long; kept when the fetch fails or the computer is on battery.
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
	mains, mainsErr := true, error(nil)
	a.Clock = func() time.Time { return now }
	a.BootedAt = func() time.Time { return booted }
	a.OnMains = func() (bool, error) { return mains, mainsErr }
	var installed []BIOSUpdate
	code, out, runErr := 0, "", error(nil)
	a.RunBIOSInstall = func(_ context.Context, u BIOSUpdate) (int, string, error) {
		installed = append(installed, u)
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
	// On battery at the install: kept, not installed
	code = BIOSOnBattery
	if a.FlashBIOS(t.Context()) || len(installed) != 1 || !a.BIOSUpdateStatus().Marked() || a.BIOSUpdateStatus().Fetched == nil {
		t.Fatalf("on battery: %+v", a.BIOSUpdateStatus())
	}
	if p := installed[0]; p.Program != filepath.Join(dir, "Latitude_5X90_1.41.0.exe") || p.Arguments != "/s /l="+dir+`\dup.log` {
		t.Errorf("the install's: %+v", p)
	}
	// Installed: waiting for the restart, not installed again, nothing fetched meanwhile
	code = 0
	if !a.FlashBIOS(t.Context()) || a.FlashBIOS(t.Context()) || len(installed) != 2 {
		t.Fatalf("installed: %d", len(installed))
	}
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{Flashed: true}) {
		t.Fatalf("installed, not restarted: %+v", w)
	}
	m.take()
	if rec, err := a.FetchMarkedBIOSUpdate(t.Context()); err != nil || rec.FlashedAt.IsZero() || len(m.take()) != 0 {
		t.Fatalf("fetched while waiting for the restart: %+v, %v", rec, err)
	}
	// Restarted after it: done, the mark and the folder gone
	booted = now.Add(time.Minute)
	if w := a.BIOSWaiting(); w != (BIOSUpdateWait{}) {
		t.Fatalf("after the restart: %+v", w)
	}
	if rec := a.BIOSUpdateStatus(); rec.Marked() || !rec.FlashedAt.IsZero() || rec.Outcome != "installed 1.41.0, the computer restarted after it" {
		t.Fatalf("done: %+v", rec)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder kept: %v", err)
	}

	// Asked for at once; refused, failed, its file gone: the mark dropped or not waiting
	for _, x := range []struct {
		code    int
		out     string
		err     error
		outcome string
	}{
		{BIOSRefused, "the BIOS has an administrator password", nil, "not installed: the BIOS has an administrator password"},
		{3, "Soft dependency error", nil, "the install failed (exit code 3): Soft dependency error"},
		{-1, "", errors.New("context deadline exceeded"), "the install failed: context deadline exceeded"},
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
		if a.FlashBIOS(t.Context()) {
			t.Fatalf("%d: installed", x.code)
		}
		if rec := a.BIOSUpdateStatus(); rec.Marked() || rec.Outcome != x.outcome {
			t.Errorf("%d: %+v", x.code, rec)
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

	// Marked again while an install waits for the restart: the new mark kept after it
	now = now.Add(time.Hour)
	a.MarkBIOSUpdate(false)
	a.FetchMarkedBIOSUpdate(t.Context())
	booted = now.Add(-time.Hour)
	if !a.FlashBIOS(t.Context()) {
		t.Fatal("not installed")
	}
	now = now.Add(time.Minute)
	a.MarkBIOSUpdate(false)
	booted = now.Add(time.Minute)
	a.BIOSWaiting()
	if rec := a.BIOSUpdateStatus(); !rec.Marked() || !rec.FlashedAt.IsZero() {
		t.Fatalf("a mark after the install: %+v", rec)
	}
	// A record unreadable: none
	os.WriteFile(filepath.Join(a.Dir, BIOSUpdateFile), []byte("{"), 0o600)
	if rec := a.BIOSUpdateStatus(); rec.Marked() {
		t.Errorf("unreadable: %+v", rec)
	}
}
