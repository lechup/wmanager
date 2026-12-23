package agent

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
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

// The install's exit codes besides 0 (installed: the restart at once), Install-BiosUpdate.ps1's: the three that say it
// changed nothing. Any other outcome (another code, an error, its time up) may have staged something: the restart
// comes too, the mark dropped (a failing install isn't tried window after window).
const (
	// BIOSNextWindow: nothing changed, for now (not on mains power or its battery low, a change of the computer's own
	// BIOS password under way, the BIOS or the agent not answering for it): the mark kept, its notice again in the next
	// window
	BIOSNextWindow = 10
	BIOSRefused    = 11 // not installed for a reason another window won't change (its output says why): the mark dropped
	// BIOSWindowsFirst: firmware Windows staged waits for a restart (two of the system's firmware never staged
	// together), or a Lenovo's BIOS setting changed to let the flash go without its password (part 33d-3b): the restart
	// for it as its notice said, the mark kept, its notice again in the next window, the BIOS read again then (decided
	// 2026-12-23); the same firmware still waiting after the agent's restart for it, the mark dropped (no restart
	// window after window)
	BIOSWindowsFirst = 12
)

// ErrBIOSInstallNotRun is RunBIOSInstall's error when the install didn't start (no payload's script, its process not
// made): it changed nothing, the mark dropped.
var ErrBIOSInstallNotRun = errors.New("the BIOS update's install didn't start")

// BIOSRestartsMax is how many restarts are started for an install that ran before it is taken as restarted after,
// Windows' start not told apart (no volatile mark, the clock set back by the flash): not one after each start.
const BIOSRestartsMax = 2

// BIOSMinCharge is the battery's charge, in percent, a BIOS update needs at least besides mains power (the highest the
// makers' tools ask for): lower, its notice doesn't come (BIOSPower), and Install-BiosUpdate.ps1 checks it again.
const BIOSMinCharge = 50

// BIOSFlash is what came of FlashBIOS, for the restart.
type BIOSFlash int

const (
	BIOSNotTried  BIOSFlash = iota // not now (the agent's own update, its lock busy, the service stopping): its notice again
	BIOSUnchanged                  // the install changed nothing (for now, refused, not started): no restart for it
	BIOSRan                        // it ran (installed, or maybe staged something): the restart at once
	// BIOSWindowsRestart: nothing installed, firmware Windows staged or a Lenovo's setting changed waiting
	// (BIOSWindowsFirst): the restart for it
	BIOSWindowsRestart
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
	// BootKey says Windows' volatile mark was made at the install (MarkBoot): gone, Windows has started again since
	BootKey  bool `json:"boot_key,omitzero"`
	Restarts int  `json:"restarts,omitzero"` // restarts started for the install that ran
	// FlashedAt is when the install ended having staged the update, or maybe (Flashed empty: another outcome): the
	// computer not restarted since, the restart at once
	FlashedAt time.Time `json:"flashed_at,omitzero"`
	Flashed   string    `json:"flashed,omitzero"`  // the version installed
	TriedAt   time.Time `json:"tried_at,omitzero"` // off mains, its battery low at the install: next window
	// WindowsFirstAt is the install finding firmware Windows staged, or a Lenovo's setting changed, waiting for a
	// restart (BIOSWindowsFirst), what it said of it (its devices, the setting) WindowsFirst, and WindowsRestartAt the
	// agent's restart for it: the same found again after that restart, the mark is dropped (no restart window after
	// window)
	WindowsFirstAt   time.Time `json:"windows_first_at,omitzero"`
	WindowsFirst     string    `json:"windows_first,omitzero"`
	WindowsRestartAt time.Time `json:"windows_restart_at,omitzero"`
	Outcome          string    `json:"outcome,omitzero"`
	OutcomeAt        time.Time `json:"outcome_at,omitzero"`
	// Ended is how the last mark ended, none now: "installed" (Installed the version) or "dropped"; "" marked, or a
	// record before part 33d-3c-2 (its outcome telling)
	Ended     string `json:"ended,omitzero"`
	Installed string `json:"installed,omitzero"`
}

// Marked says whether the job's mark is there.
func (r BIOSUpdateRecord) Marked() bool { return !r.MarkedAt.IsZero() }

// BIOSUpdateWait is the BIOS update's part in the restart (the Restarter's BIOS).
type BIOSUpdateWait struct {
	Waiting bool      // fetched and checked, on mains power: a notice for it, the install at its end
	Tried   time.Time // the install changed nothing for now then: waiting only in a window begun after
	Flashed bool      // its install ran (or maybe did), the computer not restarted since: the restart at once
	At      time.Time // asked for at once from then (zero: in the window)
	// OffMains: fetched, its computer's power not letting it now (off mains power, its battery under BIOSMinCharge):
	// not waiting, said once in a window it passes so (BIOSOffMains; part 33d-3c-2)
	OffMains bool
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
	rec.Ended, rec.Installed = "dropped", ""
	rec.clearWindowsFirst()
	a.biosOutcome(rec, outcome)
	return os.RemoveAll(filepath.Join(a.Dir, BIOSUpdateDir))
}

// clearWindowsFirst forgets the firmware Windows staged, or a Lenovo's setting changed (a new mark, a new fetch, the
// mark dropped).
func (r *BIOSUpdateRecord) clearWindowsFirst() {
	r.WindowsFirstAt, r.WindowsFirst, r.WindowsRestartAt = time.Time{}, "", time.Time{}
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
	rec.Ended, rec.Installed = "", ""
	rec.clearWindowsFirst()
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
// the next window, until BIOSMarkDays. One fetched before is kept while its file is there and the computer's BIOS is
// the one it was fetched for (read again: Windows' own firmware may have changed it, BIOSWindowsFirst).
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
	changed := rec.Fetched != nil && a.biosChanged(ctx, *rec.Fetched)
	if rec.Fetched != nil && regular(rec.Fetched.Program) && !changed {
		return rec, nil // fetched before (its install on battery, say): kept for its notice
	}
	if changed {
		rec.clearWindowsFirst() // Windows' own firmware in (its file gone only: kept, a stuck one still told)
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

// biosChanged says whether the computer's BIOS is no longer the one the update was fetched for (Windows' own firmware
// installed at the restart before, BIOSWindowsFirst): fetched again, the catalog judging it. Not read, it isn't.
func (a *Agent) biosChanged(ctx context.Context, u BIOSUpdate) bool {
	c, err := a.ReadComputer(ctx)
	return err == nil && c.BIOS != "" && c.BIOS != u.Current
}

// BIOSWaiting is the BIOS update's part in the restart now (the Restarter's BIOS): an install that ran (or was cut
// short when the agent's run before ended) waiting for the restart, or one fetched waiting for its notice, the
// computer's power letting it (BIOSPower: on mains power, its battery charged enough; its file still there: else
// fetched again in the next window). An install the computer has restarted after since is done: the record says so.
func (a *Agent) BIOSWaiting() BIOSUpdateWait {
	w := a.biosWaiting()
	a.biosWaited.Store(w.Waiting)
	return w
}

// biosWaiting is BIOSWaiting's answer: once waiting, mains power only is asked, not the battery's charge again (a
// charge held about BIOSMinCharge would end its notice and show it again; the install checks it at the end).
func (a *Agent) biosWaiting() BIOSUpdateWait {
	rec := a.biosRecord()
	if at := rec.ran(); !at.IsZero() {
		if !a.restartedSince(at, rec) && rec.Restarts < BIOSRestartsMax {
			return BIOSUpdateWait{Flashed: true, At: rec.At}
		}
		a.biosRestarted()
		return BIOSUpdateWait{}
	}
	if !rec.Marked() || rec.Fetched == nil || a.now().Sub(rec.MarkedAt) > BIOSMarkDays*24*time.Hour {
		return BIOSUpdateWait{}
	}
	if !regular(rec.Fetched.Program) {
		return BIOSUpdateWait{}
	}
	power := a.BIOSPower
	if power == nil || a.biosWaited.Load() {
		power = a.OnMains
	}
	if power != nil {
		if ok, err := power(); err != nil || !ok {
			return BIOSUpdateWait{OffMains: err == nil, Tried: rec.TriedAt, At: rec.At} // its install checks again too
		}
	}
	return BIOSUpdateWait{Waiting: true, Tried: rec.TriedAt, At: rec.At}
}

// regular says whether a file is there.
func regular(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// ran is when the install ran (it ended, or it began and was cut short): zero when none waits for the restart.
func (r BIOSUpdateRecord) ran() time.Time {
	if !r.FlashedAt.IsZero() {
		return r.FlashedAt
	}
	return r.InstallingAt
}

// restartedSince says whether Windows has started again since the install at: its volatile mark gone, else its
// start's time after it.
func (a *Agent) restartedSince(at time.Time, rec BIOSUpdateRecord) bool {
	if rec.BootKey && a.BootMarked != nil {
		if marked, err := a.BootMarked(); err == nil {
			return !marked
		}
	}
	return a.BootedAt != nil && a.BootedAt().After(at)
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
		rec.Ended, rec.Installed = "dropped", ""
		if !rec.FlashedAt.IsZero() && rec.Flashed != "" {
			rec.Ended, rec.Installed = "installed", rec.Flashed
		}
	}
	outcome := "installed " + rec.Flashed + ", the computer restarted after it"
	switch {
	case rec.FlashedAt.IsZero():
		outcome = "the install was cut short (the agent ended during it), the computer restarted after it: its BIOS " +
			"read again with the day's catalog"
	case rec.Flashed == "":
		outcome = "the computer restarted after the install; " + rec.Outcome
	}
	if !a.restartedSince(at, rec) {
		outcome = fmt.Sprintf("taken as restarted after %d restarts started for it (Windows' start not told apart): %s",
			rec.Restarts, outcome)
	}
	rec.InstallingAt, rec.BootKey, rec.Restarts, rec.FlashedAt, rec.Flashed = time.Time{}, false, 0, time.Time{}, ""
	rec.Fetched, rec.FetchedAt, rec.TriedAt = nil, time.Time{}, time.Time{}
	rec.clearWindowsFirst()
	a.biosOutcome(&rec, outcome)
	if err := errors.Join(os.RemoveAll(filepath.Join(a.Dir, BIOSUpdateDir)), write(a.Dir, BIOSUpdateFile, rec)); err != nil {
		a.Log.Error("the BIOS update's record not written", "err", err)
	}
}

// BIOSRestartStarted counts a restart started for the install that ran, or records the one for what it waits for
// (firmware Windows staged, a Lenovo's setting changed; the Restarter's FlashRestart).
func (a *Agent) BIOSRestartStarted() {
	unlock, err := a.lockBIOSUpdate()
	if err != nil {
		return
	}
	defer unlock()
	rec := a.biosRecord()
	switch {
	case !rec.ran().IsZero():
		rec.Restarts++
	case !rec.WindowsFirstAt.IsZero():
		rec.WindowsRestartAt = a.now()
	default:
		return
	}
	if err := write(a.Dir, BIOSUpdateFile, rec); err != nil {
		a.Log.Error("the BIOS update's record not written", "err", err)
	}
}

// BIOSInstalling says whether a BIOS update installs now.
func (a *Agent) BIOSInstalling() bool { return a.biosInstalling.Load() }

// BIOSUpdateRetry is how long after the BIOS update's state wasn't given (the server not reached) it is tried again.
const BIOSUpdateRetry = time.Minute

// shipBIOSUpdate gives the server the BIOS update's state when it changed (part 33d-3c-2; decided 2026-12-23: at each
// change, by a message of its own): read from its record at each round (the command's changes too), given once the
// agent started, again only when it differs; not given, tried again BIOSUpdateRetry later; one the server refuses, or
// a server before the call, not again. No record, nothing given (a computer never marked).
func (a *Agent) shipBIOSUpdate(ctx context.Context) {
	if a.Client == nil || a.now().Before(a.biosUpdateAgain) {
		return
	}
	var rec BIOSUpdateRecord
	if err := read(a.Dir, BIOSUpdateFile, &rec); err != nil {
		return // none, or unreadable (said where it is used)
	}
	st := rec.State()
	raw, err := json.Marshal(st)
	if err != nil || string(raw) == a.biosUpdateTold {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, biosShipFor)
	defer cancel()
	switch err := a.Client.SendBIOSUpdate(ctx, st); {
	case err == nil:
		a.biosUpdateTold = string(raw)
	case client.Status(err) == http.StatusBadRequest || client.Status(err) == http.StatusNotFound:
		a.biosUpdateTold = string(raw)
		a.Log.Warn("the server didn't take the BIOS update's state: not given again until it changes", "err", err)
	default: // not reached, or not now (a company closed, the server busy): again later, quietly (the poll says why)
		a.Log.Debug("the BIOS update's state not given: again later", "err", err)
		a.biosUpdateAgain = a.now().Add(BIOSUpdateRetry)
	}
}

// BIOSOffMains records a BIOS update fetched that waits for mains power in a window (the Restarter's BIOSOffMains,
// once a window): why its notice didn't come (part 33d-3c-2).
func (a *Agent) BIOSOffMains() {
	unlock, err := a.lockBIOSUpdate()
	if err != nil {
		return
	}
	defer unlock()
	rec := a.biosRecord()
	if !rec.Marked() || rec.Fetched == nil || !rec.ran().IsZero() {
		return
	}
	a.biosOutcome(&rec, fmt.Sprintf("its notice waits: off mains power, or its battery under %d%%, found in its "+
		"window (it comes once they are back, in this window or the next)", BIOSMinCharge))
	if err := write(a.Dir, BIOSUpdateFile, rec); err != nil {
		a.Log.Error("the BIOS update's record not written", "err", err)
	}
}

// State is the record as the server is given it (part 33d-3c-2; agentproto.BIOSUpdateState): where the mark stands,
// the BIOS fetched or installed, the last outcome (cut at a character's boundary, a NUL left out). An install under
// way is restarting (its outcome saying it installs): the restart comes at its end, or at once when cut short.
func (r BIOSUpdateRecord) State() agentproto.BIOSUpdateState {
	s := agentproto.BIOSUpdateState{Outcome: clip(r.Outcome, agentproto.MaxBIOSUpdateOutcome)}
	if s.Outcome != "" {
		s.OutcomeAt = r.OutcomeAt.UTC().Format(time.RFC3339)
	}
	if r.Fetched != nil {
		s.Version = r.Fetched.Version
	}
	switch {
	case !r.ran().IsZero():
		s.State = "restarting"
		if r.Flashed != "" {
			s.Version = r.Flashed
		}
	case !r.Marked():
		switch {
		case r.Ended == "installed" || r.Ended == "" && (strings.HasPrefix(r.Outcome, "installed ") ||
			strings.HasPrefix(r.Outcome, "taken as restarted") && strings.Contains(r.Outcome, "): installed ")):
			s.State, s.Version = "installed", r.Installed
		case r.Ended != "" || r.Outcome != "":
			s.State = "dropped"
		default:
			s.State = "none"
		}
	case !r.WindowsFirstAt.IsZero() && r.WindowsRestartAt.IsZero() && !r.WindowsFirstAt.Before(r.TriedAt):
		s.State = "restart-first" // (its restart not made yet, nor an install tried since)
	case r.Fetched != nil && !r.TriedAt.IsZero() && !r.TriedAt.Before(r.FetchedAt):
		s.State = "later" // (an install tried since its fetch)
	case r.Fetched != nil:
		s.State = "fetched"
	default:
		s.State = "marked"
	}
	s.Version = clip(s.Version, agentproto.MaxFirmwareText)
	return s
}

// clip is s as valid UTF-8 without a NUL, its first n bytes at most (cut at a character's boundary, an ellipsis
// ending it).
func clip(s string, n int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
	if len(s) <= n {
		return s
	}
	i := n - len("…")
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "…"
}

// FlashBIOS installs the BIOS update fetched, just before the restart (the Restarter's Flash; the payload's
// Install-BiosUpdate.ps1, as SYSTEM): BIOSRan when the computer is to restart for it at once, installed or maybe (any
// outcome but those that changed nothing). Nothing changed for now (off mains power, say) keeps the mark for the next
// window; refused, or not started, drops it, said; firmware Windows staged, or a Lenovo's setting changed, waiting for
// a restart: BIOSWindowsRestart, the mark kept for the next window, dropped when the same is found again after the
// agent's restart for it. Nothing starts once ctx (the service's) has ended; one started isn't ended by it (the
// service's stop waits for it), only by its time up.
func (a *Agent) FlashBIOS(ctx context.Context) BIOSFlash {
	if a.RunBIOSInstall == nil {
		return BIOSUnchanged
	}
	if !a.biosFlash.TryLock() { // the agent's own update under way
		return BIOSNotTried
	}
	defer a.biosFlash.Unlock()
	unlock, err := a.lockBIOSUpdate()
	if err != nil {
		a.Log.Warn("the BIOS update not installed now: its lock", "err", err)
		return BIOSNotTried
	}
	defer unlock()
	if ctx.Err() != nil {
		return BIOSNotTried // the service stopping
	}
	rec := a.biosRecord()
	switch {
	case !rec.ran().IsZero():
		return BIOSRan
	case !rec.Marked() || rec.Fetched == nil:
		return BIOSUnchanged
	}
	a.biosInstalling.Store(true)
	defer a.biosInstalling.Store(false)
	rec.InstallingAt, rec.BootKey, rec.Restarts, rec.TriedAt = a.now(), false, 0, time.Time{}
	if a.MarkBoot != nil {
		if err := a.MarkBoot(); err != nil {
			a.Log.Warn("Windows' volatile mark not made: the restart after the install judged by its start's time", "err", err)
		} else {
			rec.BootKey = true
		}
	}
	a.biosOutcome(&rec, "installing "+rec.Fetched.Version)
	if err := write(a.Dir, BIOSUpdateFile, rec); err != nil {
		a.Log.Error("the BIOS update not installed now: its record not written", "err", err)
		return BIOSNotTried
	}
	ictx, cancel := context.WithTimeout(context.WithoutCancel(ctx), BIOSInstallWait)
	defer cancel()
	code, out, err := a.RunBIOSInstall(ictx, *rec.Fetched)
	if out = strings.TrimSpace(out); len(out) > 300 { // all it said in the log, its outcome keeping its end
		a.Log.Info("the BIOS update's install said", "exit_code", code, "output", out)
	}
	out = tail(out, 300)
	rec.InstallingAt = time.Time{}
	var derr error
	windows := false
	switch {
	case err == nil && code == 0:
		rec.FlashedAt, rec.Flashed = a.now(), rec.Fetched.Version
		said := ""
		if out != "" {
			said = " (" + out + ")"
		}
		a.biosOutcome(&rec, "installed "+rec.Flashed+": restarting"+said)
	case err == nil && code == BIOSNextWindow:
		rec.TriedAt, rec.BootKey = a.now(), false
		a.biosOutcome(&rec, cmp.Or(out, "not installed for now: its notice again in the next window"))
	case err == nil && code == BIOSWindowsFirst && out == rec.WindowsFirst &&
		!rec.WindowsRestartAt.IsZero() && a.BootedAt != nil && a.BootedAt().After(rec.WindowsRestartAt):
		rec.BootKey = false
		derr = a.dropBIOSMark(&rec, "dropped: "+cmp.Or(out, "firmware Windows staged waits for a restart")+
			", still after the restart for it")
	case err == nil && code == BIOSWindowsFirst:
		rec.TriedAt, rec.BootKey, windows = a.now(), false, true
		rec.WindowsFirstAt, rec.WindowsFirst, rec.WindowsRestartAt = a.now(), out, time.Time{}
		a.biosOutcome(&rec, cmp.Or(out, "not installed, firmware Windows staged waits for a restart")+
			": the restart for it (none while a run is under way or the notice's end wasn't seen), its notice "+
			"again in the next window")
	case err == nil && code == BIOSRefused:
		rec.BootKey = false
		derr = a.dropBIOSMark(&rec, "not installed: "+out)
	case errors.Is(err, ErrBIOSInstallNotRun):
		rec.BootKey = false
		derr = a.dropBIOSMark(&rec, "not installed: "+err.Error())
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
	switch {
	case windows:
		return BIOSWindowsRestart
	case rec.FlashedAt.IsZero():
		return BIOSUnchanged
	}
	return BIOSRan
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
