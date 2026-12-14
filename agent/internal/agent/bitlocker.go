package agent

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/verify"
)

// BitLocker's recovery keys (v1.2, requirement 27; decided 2026-12-05, docs/v1.2.md): the agent gives the server
// the recovery passwords of the computer's fixed drives, all of them each time, once after it starts and again when
// they change (read every BitLockerEvery) or the server says it lacks one it had (its poll's bitlocker_held, after a
// backup was restored). The passwords are never logged nor kept on the computer by the agent.

// BitLockerEvery is how often the agent reads the recovery keys, for a key made or changed meanwhile (or tries
// again after a read or a give that failed); BitLockerReadFor is how long a read may take.
const (
	BitLockerEvery   = 5 * time.Minute
	BitLockerReadFor = 2 * time.Minute
)

// ResetItem is the library's item of a Windows reset; ResetKeysFor, how long after its script starts the agent
// gives no keys: the server's hour (counted from the run's end, a minute later; it takes the mark off then), and a
// margin. Past it, the agent gives them only when the server says it lacks them, so a mark still standing costs a
// refused send.
const (
	ResetItem    = "reset"
	ResetKeysFor = time.Hour + 5*time.Minute
)

// shipBitLocker reads the keys when it is time (at once after the agent starts, then every BitLockerEvery, or at
// once when the server lacks one), and gives them when they aren't those given last (the first time after the agent
// starts, always) or the server lacks one. A set the server will never take (400) isn't given again until it
// changes; on anything else it is, at the next read. A read or a give that fails is tried again at the next read,
// not at each round.
func (a *Agent) shipBitLocker(ctx context.Context) {
	if a.ReadBitLocker == nil {
		return
	}
	// None while a wipe stands: the server takes none then, and the wipe's fallback key is never to be sent
	if m := a.StandingMark(); m != nil && m.Type == verify.TypeLost && m.Action == verify.MarkWipe {
		return
	}
	now := a.now()
	// None after a reset's start, which the server deleted them at and takes none for (Windows restarts into the
	// reset a few seconds after its call; one that didn't happen has them given again after this)
	if t := a.resetAt.Load(); t != 0 && now.Sub(time.Unix(0, t)) < ResetKeysFor && !now.Before(time.Unix(0, t)) {
		return
	}
	if !a.bitlockerAt.IsZero() && !a.bitlockerLacking && now.Sub(a.bitlockerAt) < BitLockerEvery && !now.Before(a.bitlockerAt) {
		return
	}
	lacking := a.bitlockerLacking
	a.bitlockerAt, a.bitlockerLacking = now, false
	rctx, cancel := context.WithTimeout(ctx, BitLockerReadFor) // a read that hangs doesn't hold the agent up
	keys, unread, err := a.ReadBitLocker(rctx)
	cancel()
	if err != nil {
		a.Log.Warn("the BitLocker recovery keys couldn't be read", "err", err)
		return
	}
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, k.Protector)
	}
	slices.Sort(ids)
	a.bitlockerRead = ids
	if a.bitlockerGiven != nil && slices.Equal(ids, a.bitlockerGiven) && !lacking {
		return
	}
	switch held, err := a.Client.SendBitLockerKeys(ctx, keys, unread, now); {
	case err == nil:
		a.bitlockerGiven, a.bitlockerRefused = ids, nil
		if missing := slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return slices.Contains(held, id) }); len(missing) > 0 {
			// Not taken: a newer read was taken just before (a job's), or the server lost them; read again soon
			a.bitlockerLacking = true
			a.Log.Info("the BitLocker recovery keys given; the server doesn't hold them all yet", "missing", missing)
		} else {
			a.Log.Info("the BitLocker recovery keys given to the server", "ids", ids, "unread", unread)
		}
	case client.Status(err) == http.StatusBadRequest || client.Status(err) == http.StatusRequestEntityTooLarge:
		a.bitlockerGiven, a.bitlockerRefused = ids, ids
		a.Log.Warn("BitLocker recovery keys the server won't take; not given again until they change", "why", err.Error())
	default:
		a.Log.Warn("the BitLocker recovery keys couldn't be given to the server; again at the next read", "err", err)
	}
}

// noteBitLockerHeld takes a poll's ids of the keys the server holds (nil: not said): one the computer has that the
// server lacks has them given again at the next round.
func (a *Agent) noteBitLockerHeld(held []string) {
	if held != nil {
		a.bitlockerHeld = held
	}
	if held == nil || a.bitlockerGiven == nil || a.bitlockerRefused != nil && slices.Equal(a.bitlockerRead, a.bitlockerRefused) {
		return // not said, none given yet, or a set the server won't take (given again only when it changes)
	}
	for _, id := range a.bitlockerRead {
		if !slices.Contains(held, id) {
			a.bitlockerLacking = true
			return
		}
	}
}
