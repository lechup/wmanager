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

// LostFile is what the agent did on the computer's mark: the mark's hash, lock or shutdown, the recovery passwords
// kept.
const LostFile = "lost.json"

// The steps a lost computer reports (statements.MarkSteps).
const (
	StepShutdown = "shutdown"
	StepLocking  = "locking"
	StepLocked   = "locked"
	StepRelocked = "relocked"
	StepFound    = "found"
	StepFailed   = "failed"
)

// lostDone is what LostFile keeps.
type lostDone struct {
	Mark   string    `json:"mark"`
	Action string    `json:"action"` // lock or shutdown
	Keys   []string  `json:"keys,omitzero"`
	At     time.Time `json:"at"`
}

// LostVolume is the system drive's BitLocker, as the platform reads it.
type LostVolume struct {
	Home bool // Windows Home: no BitLocker lock (its TPM protector can't be removed)
	// Protection is "on", "suspended", or "off" (no BitLocker, decrypted, or being decrypted or encrypted without a
	// protector): only one on locks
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
}

// ErrNoWipeYet is a lost that wipes, which this agent doesn't do yet (30b-3): tried again at each round.
var ErrNoWipeYet = errors.New("the wipe isn't built into this agent yet")

// ActLost is ActOnMark with the platform's steps (Lost).
func (a *Agent) ActLost(ctx context.Context, m *verify.Mark) error {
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
	mark := a.standingHash()
	if m.Action == verify.MarkWipe {
		return ErrNoWipeYet
	}
	return a.lostLock(ctx, m, mark, done)
}

// standingHash is the standing mark's statement's hash, hex ("" none).
func (a *Agent) standingHash() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.mark == nil || !a.markStands {
		return ""
	}
	h := sha256.Sum256(a.mark.Statement)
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

func (a *Agent) lostLock(ctx context.Context, m *verify.Mark, mark string, done *lostDone) error {
	vol, err := a.Lost.Volume(ctx)
	if err != nil {
		return fmt.Errorf("reading BitLocker: %w", err)
	}
	if vol.Home || vol.Protection == "off" {
		why := "Windows Home can't be locked by BitLocker"
		if !vol.Home {
			why = "the system drive has no BitLocker protection"
		}
		return a.lostShutdown(ctx, mark, why)
	}
	if vol.Protection == "suspended" {
		if err := a.Lost.Resume(ctx); err != nil {
			a.step(ctx, mark, StepFailed, "resuming BitLocker: "+err.Error())
			return fmt.Errorf("resuming BitLocker: %w", err)
		}
		if vol, err = a.Lost.Volume(ctx); err != nil {
			return fmt.Errorf("reading BitLocker: %w", err)
		}
		if vol.Protection != "on" {
			return a.lostShutdown(ctx, mark, "BitLocker's protection doesn't come on")
		}
	}
	again := done != nil && done.Mark == mark && done.Action == "lock"
	if !again {
		keep, err := a.lostKeep(ctx, vol)
		if err != nil {
			a.step(ctx, mark, StepFailed, err.Error())
			return err
		}
		if err := a.Lost.RemoveProtectors(ctx, keep); err != nil {
			a.step(ctx, mark, StepFailed, "removing the other keys: "+err.Error())
			return fmt.Errorf("removing the other keys: %w", err)
		}
		if err := write(a.Dir, LostFile, &lostDone{Mark: mark, Action: "lock", Keys: keep, At: time.Now().UTC()}); err != nil {
			return fmt.Errorf("%w: %w", ErrKeep, err)
		}
		a.step(ctx, mark, StepLocking, "recovery passwords kept: "+strings.Join(keep, ", "))
	} else {
		a.step(ctx, mark, StepRelocked, "started again without a found")
	}
	if err := a.Lost.ForceRecovery(ctx, m.Message); err != nil {
		a.step(ctx, mark, StepFailed, "forcing BitLocker's recovery: "+err.Error())
		return fmt.Errorf("forcing BitLocker's recovery: %w", err)
	}
	if !again {
		a.step(ctx, mark, StepLocked, "BitLocker's recovery forced: restarting")
	}
	return a.Lost.Restart(ctx)
}

// lostKeep makes a new recovery password and gives the keys to the server: the new one kept when the server holds
// it; else (no answer) the newest the server said it holds, the new one removed; none such, the new one all the same.
func (a *Agent) lostKeep(ctx context.Context, vol LostVolume) ([]string, error) {
	a.mu.Lock()
	acked := slices.DeleteFunc(slices.Clone(vol.RecoveryPasswords), func(id string) bool { return !slices.Contains(a.bitlockerHeld, id) })
	a.mu.Unlock()
	id, err := a.Lost.AddRecoveryPassword(ctx)
	if err != nil {
		if len(acked) > 0 {
			a.Log.Warn("no new recovery password: the one the server holds kept", "err", err)
			return acked, nil
		}
		return nil, fmt.Errorf("making a recovery password: %w", err)
	}
	if held, err := a.giveKeys(ctx); err == nil && slices.Contains(held, id) {
		return []string{id}, nil
	} else if err != nil {
		a.Log.Warn("the server didn't take the new recovery password", "err", err)
	}
	if len(acked) > 0 {
		return acked, nil
	}
	a.Log.Warn("the server holds none of the recovery passwords: the new one kept, and the computer locked all the same")
	return []string{id}, nil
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

// lostShutdown shuts the computer down, at each start while it is marked lost.
func (a *Agent) lostShutdown(ctx context.Context, mark, why string) error {
	if err := write(a.Dir, LostFile, &lostDone{Mark: mark, Action: "shutdown", At: time.Now().UTC()}); err != nil {
		return fmt.Errorf("%w: %w", ErrKeep, err)
	}
	a.step(ctx, mark, StepShutdown, why+": it shuts down at each start")
	return a.Lost.Shutdown(ctx)
}

// lostFound undoes what was done (nothing done, nothing to undo): after a lock, the TPM protector back and the
// recovery key changed, the old ones removed once the server holds the new one.
func (a *Agent) lostFound(ctx context.Context, done *lostDone) error {
	if done == nil {
		return nil
	}
	mark := done.Mark
	if done.Action == "lock" {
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
		}
	}
	a.step(ctx, mark, StepFound, "the mark ended: "+done.Action+" undone")
	if err := os.Remove(filepath.Join(a.Dir, LostFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
