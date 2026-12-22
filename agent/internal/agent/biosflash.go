package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The BIOS update in the maintenance window (v1.4, part 33d-2; docs/v1.4.md "Drivers and BIOS", decided 2026-12-22):
// the library's single job bios-update marks the computer (wmanager-agent bios-update mark, with "now" when it asks
// for the update at once); the scheduled update fetches it at the window's start (bios-update fetch, which does
// nothing without a mark), and the restart's notice comes for it, on mains power only (the Restarter's BIOS); at the
// notice's end, just before the restart, the payload's Install-BiosUpdate.ps1 installs it (the Restarter's Flash):
// mains power again, BitLocker suspended for one restart, the install without the maker's own restart, Windows
// Update's firmware with it. A postponement postpones it too: nothing is installed before the notice ends, and the
// disk is left readable only for the restart that comes at once. The record is the agent's bios-update.json.

// BIOSUpdateFile is the BIOS update's record in the agent's folder.
const BIOSUpdateFile = "bios-update.json"

// BIOSMarkDays is how long a job's mark waits for its install (a fetch failing window after window, the computer on
// battery in each): then it is dropped, and said.
const BIOSMarkDays = 30

// BIOSInstallWait is the longest the install takes (the maker's, then Windows Update's firmware).
const BIOSInstallWait = 45 * time.Minute

// The install's exit codes besides 0 (installed: the restart at once), Install-BiosUpdate.ps1's.
const (
	BIOSOnBattery = 10 // not on mains power: the mark kept, the notice again once it is
	BIOSRefused   = 11 // not installed for a reason another window won't change (its output says why): the mark dropped
)

// BIOSUpdateRecord is the job's mark, what was fetched for it, an install waiting for the restart, and the last
// outcome, said in English (the payload's log and the agent's).
type BIOSUpdateRecord struct {
	MarkedAt  time.Time   `json:"marked_at,omitzero"` // the job's mark (zero: none)
	At        time.Time   `json:"at,omitzero"`        // asked for at once, from then (zero: in the window)
	Fetched   *BIOSUpdate `json:"fetched,omitzero"`   // fetched and checked for the mark: what the install runs
	FetchedAt time.Time   `json:"fetched_at,omitzero"`
	FlashedAt time.Time   `json:"flashed_at,omitzero"` // installed: the computer not restarted since
	Flashed   string      `json:"flashed,omitzero"`    // the version installed
	Outcome   string      `json:"outcome,omitzero"`
	OutcomeAt time.Time   `json:"outcome_at,omitzero"`
}

// Marked says whether the job's mark is there.
func (r BIOSUpdateRecord) Marked() bool { return !r.MarkedAt.IsZero() }

// BIOSUpdateWait is the BIOS update's part in the restart (the Restarter's BIOS).
type BIOSUpdateWait struct {
	Waiting bool      // fetched and checked, on mains power: a notice for it, the install at its end
	Flashed bool      // installed, the computer not restarted since: a restart needed
	At      time.Time // asked for at once from then (zero: in the window)
}

// BIOSUpdateStatus is the record as it is (bios-update status).
func (a *Agent) BIOSUpdateStatus() BIOSUpdateRecord { return a.biosRecord() }

func (a *Agent) biosRecord() BIOSUpdateRecord {
	var rec BIOSUpdateRecord
	if err := read(a.Dir, BIOSUpdateFile, &rec); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.Log.Warn("the BIOS update's record unreadable: taken as none", "err", err)
		return BIOSUpdateRecord{}
	}
	return rec
}

// biosOutcome records an outcome and logs it.
func (a *Agent) biosOutcome(rec *BIOSUpdateRecord, outcome string) {
	rec.Outcome, rec.OutcomeAt = outcome, a.now()
	a.Log.Info("the BIOS update: " + outcome)
}

// dropBIOSMark forgets the job's mark and what was fetched for it.
func (a *Agent) dropBIOSMark(rec *BIOSUpdateRecord, outcome string) error {
	rec.MarkedAt, rec.At, rec.Fetched, rec.FetchedAt = time.Time{}, time.Time{}, nil, time.Time{}
	a.biosOutcome(rec, outcome)
	return os.RemoveAll(filepath.Join(a.Dir, BIOSUpdateDir))
}

// MarkBIOSUpdate marks the computer for its newer BIOS (the job bios-update): in its next maintenance window, or at
// once (now). Anything fetched before is fetched again.
func (a *Agent) MarkBIOSUpdate(now bool) (BIOSUpdateRecord, error) {
	unlock, err := a.lockBIOSUpdate()
	if err != nil {
		return BIOSUpdateRecord{}, err
	}
	defer unlock()
	rec := a.biosRecord()
	if err := os.RemoveAll(filepath.Join(a.Dir, BIOSUpdateDir)); err != nil {
		return rec, err
	}
	t := a.now()
	rec.MarkedAt, rec.At, rec.Fetched, rec.FetchedAt = t, time.Time{}, nil, time.Time{}
	when := "in the next maintenance window"
	if now {
		rec.At, when = t, "at once"
	}
	a.biosOutcome(&rec, "marked: "+when)
	return rec, write(a.Dir, BIOSUpdateFile, rec)
}

// FetchMarkedBIOSUpdate fetches the newer BIOS for the job's mark (bios-update fetch: the scheduled update at the
// window's start, or the job asking for it at once): nothing without a mark, or while an install waits for the
// restart. Fetched and checked, it waits for the restart's notice; none newer drops the mark; an error keeps it for
// the next window, until BIOSMarkDays.
func (a *Agent) FetchMarkedBIOSUpdate(ctx context.Context) (BIOSUpdateRecord, error) {
	if a.ReadComputer == nil || a.CheckSigned == nil {
		return BIOSUpdateRecord{}, errors.New("no BIOS update fetched on this system")
	}
	unlock, err := a.lockBIOSUpdate()
	if err != nil {
		return BIOSUpdateRecord{}, err
	}
	defer unlock()
	rec := a.biosRecord()
	switch {
	case !rec.Marked() || !rec.FlashedAt.IsZero():
		return rec, nil
	case a.now().Sub(rec.MarkedAt) > BIOSMarkDays*24*time.Hour:
		err := a.dropBIOSMark(&rec, fmt.Sprintf("dropped: not installed in %d days (%s)", BIOSMarkDays, rec.Outcome))
		return rec, errors.Join(err, write(a.Dir, BIOSUpdateFile, rec))
	}
	u, err := a.fetchBIOS(ctx)
	switch {
	case err != nil:
		rec.Fetched, rec.FetchedAt = nil, time.Time{}
		a.biosOutcome(&rec, "not fetched (tried again in the next window): "+err.Error())
	case u.Maker == "":
		err = a.dropBIOSMark(&rec, "not a Dell, Lenovo or HP: no maker's catalog")
	case !u.Newer:
		err = a.dropBIOSMark(&rec, "its maker's catalog lists none newer than "+u.Current)
	default:
		rec.Fetched, rec.FetchedAt = &u, a.now()
		a.biosOutcome(&rec, "fetched "+u.Version+": waiting for the restart's notice")
	}
	return rec, errors.Join(err, write(a.Dir, BIOSUpdateFile, rec))
}

// BIOSWaiting is the BIOS update's part in the restart now (the Restarter's BIOS): an install waiting for the restart,
// or one fetched waiting for its notice, the computer on mains power (its file still there: else fetched again in the
// next window). An install the computer has restarted after since is done: the record says so.
func (a *Agent) BIOSWaiting() BIOSUpdateWait {
	rec := a.biosRecord()
	if !rec.FlashedAt.IsZero() {
		if a.BootedAt == nil || !a.BootedAt().After(rec.FlashedAt) {
			return BIOSUpdateWait{Flashed: true, At: rec.At}
		}
		a.biosRestarted()
		return BIOSUpdateWait{}
	}
	if !rec.Marked() || rec.Fetched == nil || a.now().Sub(rec.MarkedAt) > BIOSMarkDays*24*time.Hour {
		return BIOSUpdateWait{}
	}
	if fi, err := os.Stat(rec.Fetched.Program); err != nil || !fi.Mode().IsRegular() {
		return BIOSUpdateWait{}
	}
	if a.OnMains != nil {
		if mains, err := a.OnMains(); err != nil || !mains {
			return BIOSUpdateWait{} // its install checks again too
		}
	}
	return BIOSUpdateWait{Waiting: true, At: rec.At}
}

// biosRestarted records an install the computer has restarted after: done (its BIOS is read again with the day's
// catalog), the mark dropped unless the job marked it again since.
func (a *Agent) biosRestarted() {
	unlock, err := a.lockBIOSUpdate()
	if err != nil {
		return // the next look
	}
	defer unlock()
	rec := a.biosRecord()
	if rec.FlashedAt.IsZero() {
		return
	}
	if !rec.MarkedAt.After(rec.FlashedAt) {
		rec.MarkedAt, rec.At = time.Time{}, time.Time{}
	}
	v := rec.Flashed
	rec.FlashedAt, rec.Flashed, rec.Fetched, rec.FetchedAt = time.Time{}, "", nil, time.Time{}
	a.biosOutcome(&rec, "installed "+v+", the computer restarted after it")
	if err := errors.Join(os.RemoveAll(filepath.Join(a.Dir, BIOSUpdateDir)), write(a.Dir, BIOSUpdateFile, rec)); err != nil {
		a.Log.Error("the BIOS update's record not written", "err", err)
	}
}

// FlashBIOS installs the BIOS update fetched, just before the restart (the Restarter's Flash; the payload's
// Install-BiosUpdate.ps1, as SYSTEM): true when it did, the computer to restart for it at once. Not on mains power
// keeps the mark; refused or failed drops it (a failing install isn't tried window after window), said.
func (a *Agent) FlashBIOS(ctx context.Context) bool {
	if a.RunBIOSInstall == nil {
		return false
	}
	unlock, err := a.lockBIOSUpdate()
	if err != nil {
		a.Log.Warn("the BIOS update not installed: its lock", "err", err)
		return false
	}
	defer unlock()
	rec := a.biosRecord()
	if !rec.Marked() || rec.Fetched == nil || !rec.FlashedAt.IsZero() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, BIOSInstallWait)
	defer cancel()
	a.Log.Info("installing the BIOS update", "version", rec.Fetched.Version, "program", rec.Fetched.Program)
	code, out, err := a.RunBIOSInstall(ctx, *rec.Fetched)
	if out = strings.TrimSpace(out); len(out) > 300 {
		out = out[len(out)-300:]
	}
	var derr error
	switch {
	case err != nil:
		derr = a.dropBIOSMark(&rec, "the install failed: "+err.Error())
	case code == 0:
		rec.FlashedAt, rec.Flashed = a.now(), rec.Fetched.Version
		a.biosOutcome(&rec, "installed "+rec.Flashed+": restarting")
	case code == BIOSOnBattery:
		a.biosOutcome(&rec, "not on mains power: the install waits for it")
	case code == BIOSRefused:
		derr = a.dropBIOSMark(&rec, "not installed: "+out)
	default:
		derr = a.dropBIOSMark(&rec, fmt.Sprintf("the install failed (exit code %d): %s", code, out))
	}
	if err := errors.Join(derr, write(a.Dir, BIOSUpdateFile, rec)); err != nil {
		a.Log.Error("the BIOS update's record not written", "err", err)
	}
	return !rec.FlashedAt.IsZero()
}
