package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/verify"
)

// What the agent does on a lost computer (v1.2, requirement 30; decided 2026-12-05, docs/v1.2.md "30 A lost
// computer"), built in, its order here and the platform's steps on the system drive (LostSteps: winagent, lost.ps1).
//
// The lock: protection resumed if BitLocker is suspended (a suspended drive's clear key would open it), and checked
// on; a new recovery password made, given the server, and kept when the server holds it (else the newest the server
// said it held is kept, and the new one goes); every other recovery password, external key and password removed; the
// lock reported; the recovery screen's message set and BitLocker's recovery forced (its TPM protector removed); the
// computer restarted. A power cut in between still ends on the recovery screen. Started again (its recovery key typed,
// no found), it forces the recovery again. Windows Home (no lock), or a drive without BitLocker's protection: it shuts
// down at each start instead. Found (or the mark ended): the TPM protector back and protection on, the message gone,
// and the recovery key changed (it was shown, to be typed).

// LostFile is what the agent did on the computer's mark: the mark's hash, lock, wipe or shutdown, the recovery
// passwords kept, the wipe's progress.
const LostFile = "lost.json"

// The steps a lost computer reports (statements.MarkSteps).
const (
	StepShutdown     = "shutdown"
	StepLocking      = "locking"
	StepLocked       = "locked"
	StepRelocked     = "relocked"
	StepFound        = "found"
	StepWiping       = "wiping"
	StepWipeFallback = "wipefallback"
	StepFailed       = "failed"
)

// lostDone is what LostFile keeps.
type lostDone struct {
	Mark   string   `json:"mark"`
	Action string   `json:"action"` // lock, wipe or shutdown
	Keys   []string `json:"keys,omitzero"`
	Forced bool     `json:"forced,omitzero"` // the lock's recovery forced (a start after it: relocked)
	// The wipe's: the drive had BitLocker (Home: Windows Home's), its recovery passwords removed (Cleared), and when
	// Windows' reset was called (zero: not yet, or tried again at the next start)
	BitLocker bool      `json:"bitlocker,omitzero"`
	Home      bool      `json:"home,omitzero"`
	Cleared   bool      `json:"cleared,omitzero"`
	WipeAt    time.Time `json:"wipe_at,omitzero"`
	At        time.Time `json:"at"`
}

// LostVolume is the system drive's BitLocker, as the platform reads it.
type LostVolume struct {
	Home bool // Windows Home: no BitLocker lock (its TPM protector can't be removed)
	// Protection is "on", "suspended" (off, the drive fully encrypted with a protector), or "off" (no BitLocker,
	// decrypted, or being encrypted or decrypted: BitLocker reads its protection off until the encryption is done):
	// only one on locks
	Protection        string
	RecoveryPasswords []string // their protectors' ids
}

// LostSteps are the platform's steps on the system drive.
type LostSteps interface {
	Volume(ctx context.Context) (LostVolume, error)
	Resume(ctx context.Context) error
	AddRecoveryPassword(ctx context.Context) (string, error) // its id
	// RemoveProtectors removes every recovery password but those kept, and the external keys and passwords
	RemoveProtectors(ctx context.Context, keep []string) error
	// ForceRecovery sets the recovery screen's message ("" none) and forces BitLocker's recovery at the next start
	ForceRecovery(ctx context.Context, message string) error
	Restart(ctx context.Context) error // the users signed out
	Shutdown(ctx context.Context) error
	// Unlock is the found's: the TPM protector back, protection on, the recovery screen's message removed
	Unlock(ctx context.Context) error
	// ClearForWipe leaves the drive to its TPM alone (put back when gone), protection on, every recovery password,
	// external key and password removed (nothing on a drive without BitLocker)
	ClearForWipe(ctx context.Context) error
	// EnableRecovery puts Windows' recovery environment back when it is off (the reset needs it)
	EnableRecovery(ctx context.Context) error
	// Wipe starts Windows' reset, removing everything (MDM_RemoteWipe.doWipeProtectedMethod)
	Wipe(ctx context.Context) error
	// LockNeverSent is the wipe's fallback: every protector replaced with a recovery password never sent, the
	// recovery forced
	LockNeverSent(ctx context.Context) error
}

// ActLost is ActOnMark with the platform's steps (Lost).
func (a *Agent) ActLost(ctx context.Context, m *verify.Mark, mark string) error {
	if a.Lost == nil {
		return errors.New("no steps for a lost computer on this platform")
	}
	var done *lostDone
	var d lostDone
	if err := read(a.Dir, LostFile, &d); err == nil {
		done = &d
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s: %w", LostFile, err)
	}
	if m == nil || m.Type == verify.TypeFound {
		return a.lostFound(ctx, done)
	}
	if m.Action == verify.MarkWipe {
		return a.lostWipe(ctx, mark, done)
	}
	return a.lostLock(ctx, m, mark, done)
}

// markHash is a mark's statement's hash, hex ("" for none).
func markHash(s *verify.Signed) string {
	if s == nil {
		return ""
	}
	h := sha256.Sum256(s.Statement)
	return hex.EncodeToString(h[:])
}

// step tells the server a step (best effort: the computer goes on without it, as a lost one may not reach it).
func (a *Agent) step(ctx context.Context, mark, step, detail string) {
	a.Log.Warn("a lost computer's step", "step", step, "detail", detail)
	if mark == "" {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := a.Client.SendMarkStep(sctx, mark, step, detail); err != nil {
		a.Log.Warn("couldn't tell the server the step", "step", step, "err", err)
	}
}

// lostLock locks the computer (its order above). A step that fails is told and the computer shut down: it isn't left
// in use, and is locked at its next start.
func (a *Agent) lostLock(ctx context.Context, m *verify.Mark, mark string, done *lostDone) error {
	fail := func(what string, err error) error {
		a.step(ctx, mark, StepFailed, what+": "+err.Error())
		if serr := a.lostShutdown(ctx, mark, what+" failed", done); serr != nil {
			return errors.Join(fmt.Errorf("%s: %w", what, err), serr)
		}
		return fmt.Errorf("%s: %w", what, err)
	}
	vol, err := a.Lost.Volume(ctx)
	if err != nil {
		return fail("reading BitLocker", err)
	}
	if vol.Home || vol.Protection == "off" {
		why := "Windows Home can't be locked by BitLocker"
		if !vol.Home {
			why = "the system drive has no BitLocker protection (none, or its encryption not done)"
		}
		return a.lostShutdown(ctx, mark, why, done)
	}
	if vol.Protection == "suspended" {
		if err := a.Lost.Resume(ctx); err != nil {
			return fail("resuming BitLocker", err)
		}
		if vol, err = a.Lost.Volume(ctx); err != nil {
			return fail("reading BitLocker", err)
		}
		if vol.Protection != "on" {
			return a.lostShutdown(ctx, mark, "BitLocker's protection doesn't come on", done)
		}
	}
	// Its keys done before (for this mark): the recovery forced again, as it was (started without a found) or wasn't
	keysDone := done != nil && done.Mark == mark && done.Action == "lock"
	again := keysDone && done.Forced
	if !keysDone {
		keep, err := a.lostKeep(ctx, vol)
		if errors.Is(err, errNoKeyHeld) {
			return a.lostShutdown(ctx, mark, err.Error(), done)
		}
		if err != nil {
			return fail("the recovery password", err)
		}
		if err := a.Lost.RemoveProtectors(ctx, keep); err != nil {
			return fail("removing the other keys", err)
		}
		done = &lostDone{Mark: mark, Action: "lock", Keys: keep, At: time.Now().UTC()}
		if err := write(a.Dir, LostFile, done); err != nil {
			return fmt.Errorf("%w: %w", ErrKeep, err)
		}
		a.step(ctx, mark, StepLocking, "recovery passwords kept: "+strings.Join(keep, ", "))
	}
	if err := a.Lost.ForceRecovery(ctx, m.Message); err != nil {
		return fail("forcing BitLocker's recovery", err)
	}
	if again {
		a.step(ctx, mark, StepRelocked, "started again without a found: BitLocker's recovery forced again")
	} else {
		done.Forced = true
		if err := write(a.Dir, LostFile, done); err != nil {
			a.Log.Warn("couldn't keep that the recovery was forced", "err", err)
		}
		a.step(ctx, mark, StepLocked, "BitLocker's recovery forced: restarting")
	}
	return a.Lost.Restart(ctx)
}

// WipeWait is how long the agent waits, once Windows' reset was called, for Windows to restart into it: still running
// after it, or started again under the same mark, the reset didn't start, and the fallback is taken.
const WipeWait = 10 * time.Minute

// ErrMarkWaiting is a mark acted on that waits for Windows (the wipe's reset to start): the agent acts on it again at
// the next round, saying nothing.
var ErrMarkWaiting = errors.New("waiting for Windows to restart into its reset")

// lostWipe wipes the computer (docs/v1.2.md "The wipe, in its order"): the wipe told (the server deleted its keys
// when it got the mark); the drive left to its TPM alone, every recovery password removed (only this computer's TPM
// opens it until the reset formats it; the data drives' too); Windows' recovery environment put back when off;
// Windows' reset started, and waited for (WipeWait). The reset that can't start, or doesn't: every protector replaced
// with a recovery password never sent, the recovery forced, the computer restarted (the data unreadable, the computer
// to be installed again); on Windows Home (whose TPM protector can't be removed) or a drive without BitLocker, shut
// down at each start, and the reset tried again at each. A lost that wipes doesn't lock first.
func (a *Agent) lostWipe(ctx context.Context, mark string, done *lostDone) error {
	if done != nil && done.Mark == mark && done.Action == "wipe" && !done.WipeAt.IsZero() {
		// Called before: running still, or again, the reset didn't start
		if wait := WipeWait - time.Since(done.WipeAt); wait > 0 && wait <= WipeWait {
			return ErrMarkWaiting
		}
		return a.wipeFallback(ctx, mark, done, "Windows didn't restart into its reset")
	}
	vol, err := a.Lost.Volume(ctx)
	if err != nil {
		a.Log.Warn("BitLocker can't be read: its keys removed as they can be, then the reset", "err", err)
	}
	// Unread: as if with BitLocker (its keys removed, the fallback tried: they fail on a drive without it)
	w := &lostDone{Mark: mark, Action: "wipe", BitLocker: err != nil || vol.Protection != "off", Home: err == nil && vol.Home,
		At: time.Now().UTC()}
	if err := write(a.Dir, LostFile, w); err != nil {
		return fmt.Errorf("%w: %w", ErrKeep, err)
	}
	if w.BitLocker {
		a.step(ctx, mark, StepWiping, "the recovery passwords removed, then Windows' reset")
		if err := a.Lost.ClearForWipe(ctx); err != nil {
			// The reset formats the drive all the same
			a.step(ctx, mark, StepFailed, "removing the recovery passwords: "+err.Error())
		} else {
			w.Cleared = true
		}
	} else {
		a.step(ctx, mark, StepWiping, "no BitLocker: Windows' reset")
	}
	err = a.Lost.EnableRecovery(ctx)
	if err == nil {
		err = a.Lost.Wipe(ctx)
	}
	if err != nil {
		return a.wipeFallback(ctx, mark, w, "Windows' reset couldn't start ("+err.Error()+")")
	}
	w.WipeAt = time.Now().UTC()
	if err := write(a.Dir, LostFile, w); err != nil {
		a.Log.Warn("couldn't keep that the reset was called", "err", err)
	}
	return ErrMarkWaiting // Windows restarts into its reset: until then (WipeWait), nothing more
}

// wipeFallback is the wipe's way when the reset doesn't start: the drive locked with a key never sent and the
// computer restarted (BitLocker, not Home); else shut down at each start (the reset tried again at each).
func (a *Agent) wipeFallback(ctx context.Context, mark string, w *lostDone, why string) error {
	w.WipeAt = time.Time{} // the next start tries the reset again
	if !w.BitLocker || w.Home {
		return a.lostShutdown(ctx, mark, why, w)
	}
	if err := a.Lost.LockNeverSent(ctx); err != nil {
		a.step(ctx, mark, StepFailed, "the wipe's fallback: "+err.Error())
		return a.lostShutdown(ctx, mark, why+", nor its fallback", w)
	}
	a.step(ctx, mark, StepWipeFallback, why+": the drive locked with a key never sent")
	return a.Lost.Restart(ctx)
}

// errNoKeyHeld is a lock with no recovery password the server holds: not done (nobody could open the drive, even
// after a found); the computer shut down until the server takes one (decided 2026-12-07).
var errNoKeyHeld = errors.New("no recovery password the server holds yet: shut down until it takes one, then locked")

// lostKeep makes a new recovery password and gives the keys to the server: the new one kept when the server holds
// it; else (no answer) the ones the server said it holds at the last poll that said them, the new one removed (the
// design's "the last recovery password the server acknowledged": which of them is newest isn't known); none such,
// errNoKeyHeld.
func (a *Agent) lostKeep(ctx context.Context, vol LostVolume) ([]string, error) {
	a.mu.Lock()
	acked := slices.DeleteFunc(slices.Clone(vol.RecoveryPasswords), func(id string) bool { return !slices.Contains(a.bitlockerHeld, id) })
	a.mu.Unlock()
	id, err := a.Lost.AddRecoveryPassword(ctx)
	if err != nil {
		if len(acked) > 0 {
			a.Log.Warn("no new recovery password: the ones the server holds kept", "err", err)
			return acked, nil
		}
		return nil, fmt.Errorf("making a recovery password: %w", err)
	}
	held, err := a.giveKeys(ctx)
	if err == nil && slices.Contains(held, id) {
		return []string{id}, nil
	}
	if err != nil {
		a.Log.Warn("the server didn't take the new recovery password", "err", err)
	} else {
		acked = slices.DeleteFunc(slices.Clone(vol.RecoveryPasswords), func(id string) bool { return !slices.Contains(held, id) })
	}
	if len(acked) > 0 {
		return acked, nil
	}
	return nil, errNoKeyHeld
}

// giveKeys reads the computer's recovery passwords and gives them to the server: the ids it holds.
func (a *Agent) giveKeys(ctx context.Context) ([]string, error) {
	if a.ReadBitLocker == nil {
		return nil, errors.New("no way to read the recovery passwords on this platform")
	}
	rctx, cancel := context.WithTimeout(ctx, BitLockerReadFor)
	keys, unread, err := a.ReadBitLocker(rctx)
	cancel()
	if err != nil {
		return nil, err
	}
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return a.Client.SendBitLockerKeys(sctx, keys, unread, time.Now())
}

// lostShutdown shuts the computer down, at each start while it is marked lost. A lock or a wipe begun for this mark
// stays recorded (written as it stands): the next start goes on from there, and a found undoes it.
func (a *Agent) lostShutdown(ctx context.Context, mark, why string, done *lostDone) error {
	keep := done != nil && done.Mark == mark && (done.Action == "lock" || done.Action == "wipe")
	rec := done
	if !keep {
		rec = &lostDone{Mark: mark, Action: "shutdown", At: time.Now().UTC()}
	}
	if err := write(a.Dir, LostFile, rec); err != nil {
		return fmt.Errorf("%w: %w", ErrKeep, err)
	}
	a.step(ctx, mark, StepShutdown, why+": it shuts down at each start")
	return a.Lost.Shutdown(ctx)
}

// lostFound undoes what was done (nothing done, nothing to undo): after a lock, the TPM protector back and the
// recovery key changed, the old ones removed once the server holds the new one, and the keys given again (the
// server's copy of the one shown gone at once).
func (a *Agent) lostFound(ctx context.Context, done *lostDone) error {
	if done == nil {
		return nil
	}
	mark := done.Mark
	// A lock's keys done, the recovery forced or not (its message set); a wipe's that removed the drive's keys (the reset
	// not run): the TPM back and a key. A drive without BitLocker is left as it was (not turned on here)
	if done.Action == "lock" || done.Action == "wipe" && done.BitLocker {
		if err := a.Lost.Unlock(ctx); err != nil {
			a.step(ctx, mark, StepFailed, "putting the TPM back: "+err.Error())
			return fmt.Errorf("putting the TPM back: %w", err)
		}
		// The key typed at the computer was shown: changed now
		if id, err := a.Lost.AddRecoveryPassword(ctx); err != nil {
			a.Log.Warn("no new recovery password after the found: change it with a signed job", "err", err)
		} else if held, err := a.giveKeys(ctx); err != nil || !slices.Contains(held, id) {
			a.Log.Warn("the server doesn't hold the new recovery password: the one shown kept too", "err", err)
		} else if err := a.Lost.RemoveProtectors(ctx, []string{id}); err != nil {
			a.Log.Warn("couldn't remove the recovery password shown", "err", err)
		} else if _, err := a.giveKeys(ctx); err != nil { // the server's copy of the one shown gone now, not at the next read
			a.Log.Warn("the recovery passwords after the found couldn't be given; again at the next read", "err", err)
		}
	}
	a.step(ctx, mark, StepFound, "the mark ended: "+done.Action+" undone")
	if err := os.Remove(filepath.Join(a.Dir, LostFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
