package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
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

// BIOSInstallWait is the longest the install takes (the maker's, then Windows Update's firmware: each stages the
// update, which the firmware flashes at the restart); then it is ended, all it started with it.
const BIOSInstallWait = 45 * time.Minute

// The install's exit codes besides 0 (installed: the restart at once), Install-BiosUpdate.ps1's: the two that say it
// changed nothing. Any other outcome (another code, an error, its time up) may have staged something: the restart
// comes too, the mark dropped (a failing install isn't tried window after window).
const (
	BIOSOnBattery = 10 // not on mains power: the mark kept, its notice again in the next window
	BIOSRefused   = 11 // not installed for a reason another window won't change (its output says why): the mark dropped
)

// BIOSUpdateRecord is the job's mark, what was fetched for it, an install under way or waiting for the restart, and
// the last outcome, said in English (the payload's log and the agent's).
type BIOSUpdateRecord struct {
	MarkedAt  time.Time   `json:"marked_at,omitzero"` // the job's mark (zero: none)
	At        time.Time   `json:"at,omitzero"`        // asked for at once, from then (zero: in the window)
	Fetched   *BIOSUpdate `json:"fetched,omitzero"`   // fetched and checked for the mark: what the install runs
	FetchedAt time.Time   `json:"fetched_at,omitzero"`
	// InstallingAt is when the install began, until it ended: found by another of the agent's runs (the one before
	// ended during it, the install with it), it may have staged something
	InstallingAt time.Time `json:"installing_at,omitzero"`
	Boot         uint32    `json:"boot,omitzero"` // Windows' start the install ran in (BootID; 0: not known)
	// FlashedAt is when the install ended having staged the update, or maybe (Flashed empty: another outcome): the
	// computer not restarted since, the restart at once
	FlashedAt time.Time `json:"flashed_at,omitzero"`
	Flashed   string    `json:"flashed,omitzero"`  // the version installed
	TriedAt   time.Time `json:"tried_at,omitzero"` // not on mains power at the install: its notice in the next window
	Outcome   string    `json:"outcome,omitzero"`
	OutcomeAt time.Time `json:"outcome_at,omitzero"`
}

// Marked says whether the job's mark is there.
func (r BIOSUpdateRecord) Marked() bool { return !r.MarkedAt.IsZero() }

// BIOSUpdateWait is the BIOS update's part in the restart (the Restarter's BIOS).
type BIOSUpdateWait struct {
	Waiting bool      // fetched and checked, on mains power: a notice for it, the install at its end
	Tried   time.Time // the install found no mains power then: waiting only in a window begun after
	Flashed bool      // its install ran (or maybe did), the computer not restarted since: the restart at once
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
	rec.MarkedAt, rec.At, rec.Fetched, rec.FetchedAt, rec.TriedAt = time.Time{}, time.Time{}, nil, time.Time{}, time.Time{}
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
	rec.MarkedAt, rec.At, rec.Fetched, rec.FetchedAt, rec.TriedAt = t, time.Time{}, nil, time.Time{}, time.Time{}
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
	case !rec.Marked() || !rec.FlashedAt.IsZero() || !rec.InstallingAt.IsZero():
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

// BIOSWaiting is the BIOS update's part in the restart now (the Restarter's BIOS): an install that ran (or was cut
// short when the agent's run before ended) waiting for the restart, or one fetched waiting for its notice, the
// computer on mains power (its file still there: else fetched again in the next window). An install the computer has
// restarted after since is done: the record says so.
func (a *Agent) BIOSWaiting() BIOSUpdateWait {
	rec := a.biosRecord()
	if at := rec.ran(); !at.IsZero() {
		if !a.restartedSince(at, rec.Boot) {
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
	return BIOSUpdateWait{Waiting: true, Tried: rec.TriedAt, At: rec.At}
}

// ran is when the install ran (it ended, or it began and was cut short): zero when none waits for the restart.
func (r BIOSUpdateRecord) ran() time.Time {
	if !r.FlashedAt.IsZero() {
		return r.FlashedAt
	}
	return r.InstallingAt
}

// restartedSince says whether Windows has started again since the install at, in the start boot: its count of
// starts, else its start's time.
func (a *Agent) restartedSince(at time.Time, boot uint32) bool {
	if a.BootID != nil && boot != 0 {
		if id, err := a.BootID(); err == nil {
			return id != boot
		}
	}
	return a.BootedAt != nil && a.BootedAt().After(at)
}

// bootID is Windows' start now (0: not known).
func (a *Agent) bootID() uint32 {
	if a.BootID == nil {
		return 0
	}
	id, err := a.BootID()
	if err != nil {
		a.Log.Warn("Windows' start count unreadable: the restart after the install judged by its time", "err", err)
		return 0
	}
	return id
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
	at := rec.ran()
	if at.IsZero() {
		return
	}
	if !rec.MarkedAt.After(at) {
		rec.MarkedAt, rec.At = time.Time{}, time.Time{}
	}
	outcome := "installed " + rec.Flashed + ", the computer restarted after it"
	switch {
	case rec.FlashedAt.IsZero():
		outcome = "the install was cut short (the agent ended during it), the computer restarted after it: its BIOS " +
			"read again with the day's catalog"
	case rec.Flashed == "":
		outcome = "the computer restarted after the install; " + rec.Outcome
	}
	rec.InstallingAt, rec.Boot, rec.FlashedAt, rec.Flashed = time.Time{}, 0, time.Time{}, ""
	rec.Fetched, rec.FetchedAt, rec.TriedAt = nil, time.Time{}, time.Time{}
	a.biosOutcome(&rec, outcome)
	if err := errors.Join(os.RemoveAll(filepath.Join(a.Dir, BIOSUpdateDir)), write(a.Dir, BIOSUpdateFile, rec)); err != nil {
		a.Log.Error("the BIOS update's record not written", "err", err)
	}
}

// BIOSInstalling says whether a BIOS update installs now (the service's stop waits for it: its install would end
// with the agent).
func (a *Agent) BIOSInstalling() bool { return a.biosInstalling.Load() }

// FlashBIOS installs the BIOS update fetched, just before the restart (the Restarter's Flash; the payload's
// Install-BiosUpdate.ps1, as SYSTEM): true when the computer is to restart for it at once, installed or maybe (any
// outcome but the two that changed nothing). Not on mains power keeps the mark for the next window; refused drops it,
// said. The install isn't ended by the agent's stop (the service waits for it), only by its time up.
func (a *Agent) FlashBIOS(ctx context.Context) bool {
	if a.RunBIOSInstall == nil || !a.biosFlash.TryLock() { // the agent's own update under way: the next notice
		return false
	}
	defer a.biosFlash.Unlock()
	unlock, err := a.lockBIOSUpdate()
	if err != nil {
		a.Log.Warn("the BIOS update not installed: its lock", "err", err)
		return false
	}
	defer unlock()
	rec := a.biosRecord()
	if !rec.Marked() || rec.Fetched == nil || !rec.ran().IsZero() {
		return false
	}
	a.biosInstalling.Store(true)
	defer a.biosInstalling.Store(false)
	rec.InstallingAt, rec.Boot, rec.TriedAt = a.now(), a.bootID(), time.Time{}
	a.biosOutcome(&rec, "installing "+rec.Fetched.Version)
	if err := write(a.Dir, BIOSUpdateFile, rec); err != nil {
		a.Log.Error("the BIOS update not installed: its record not written", "err", err)
		return false
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), BIOSInstallWait)
	defer cancel()
	code, out, err := a.RunBIOSInstall(ctx, *rec.Fetched)
	out = tail(strings.TrimSpace(out), 300)
	rec.InstallingAt = time.Time{}
	var derr error
	switch {
	case err == nil && code == 0:
		rec.FlashedAt, rec.Flashed = a.now(), rec.Fetched.Version
		a.biosOutcome(&rec, "installed "+rec.Flashed+": restarting")
	case err == nil && code == BIOSOnBattery:
		rec.TriedAt = a.now()
		a.biosOutcome(&rec, "not installed, not on mains power: its notice again in the next window")
	case err == nil && code == BIOSRefused:
		rec.Boot = 0
		derr = a.dropBIOSMark(&rec, "not installed: "+out)
	default:
		what := fmt.Sprintf("exit code %d", code)
		if err != nil {
			what = err.Error()
		}
		rec.FlashedAt = a.now() // the mark dropped, the folder removed after the restart
		a.biosOutcome(&rec, fmt.Sprintf("the install failed (%s): %s; restarting, in case it staged something", what, out))
	}
	if err := errors.Join(derr, write(a.Dir, BIOSUpdateFile, rec)); err != nil {
		a.Log.Error("the BIOS update's record not written", "err", err)
	}
	return !rec.FlashedAt.IsZero()
}

// tail is the last n bytes of s at most, from a character's start.
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}
