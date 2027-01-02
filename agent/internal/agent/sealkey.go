package agent

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/seal"
)

// The sealing key (v1.5, part 45a-3; docs/agent.md, "The sealing keys"): the agent opens the computer's sealing key
// in its TPM, or makes it, and gives the server its public part signed with the computer's key, once after it starts
// and again at least once in agentproto.SealKeyResign (opened again each time: a key made anew meanwhile goes); the
// server passes it on to the company's computers, each of which checks it against the computer's id its verified
// state names before it seals to it (receivers).

// SealKeyRetry is how long after a sealing key that couldn't be opened, signed or given the agent tries again.
const SealKeyRetry = 10 * time.Minute

// ErrSealKeyLasting is a sealing key the TPM can't make as asked (made, it reads otherwise): tried again only after
// agentproto.SealKeyResign, or at the agent's next start, not each SealKeyRetry (a key made each time, seconds each).
var ErrSealKeyLasting = errors.New("the TPM can't make the sealing key as asked")

// sealWait waits d before the sealing key is tried again.
func (a *Agent) sealWait(now time.Time, d time.Duration) { a.sealFrom, a.sealTry = now, now.Add(d) }

// sealFailed logs a failure of the sealing key once for each, not each time it is tried again.
func (a *Agent) sealFailed(msg string, err error) {
	if err.Error() != a.sealErr {
		a.Log.Error(msg, "err", err)
	}
	a.sealErr = err.Error()
}

// shipSealKey gives the server the computer's sealing key, signed now, when it gave none since the agent started, or
// SealKeyResign ago. One the server will never take (400, 413; 404: a server without the call) isn't given again
// until then.
func (a *Agent) shipSealKey(ctx context.Context) {
	if a.SealKey == nil {
		return
	}
	now := a.now()
	if !a.sealTry.IsZero() && now.Before(a.sealTry) && !now.Before(a.sealFrom) { // a clock moved back: at once
		return
	}
	if a.sealGiven != nil && now.Sub(a.sealAt) < agentproto.SealKeyResign && !now.Before(a.sealAt) {
		return
	}
	a.sealWait(now, SealKeyRetry)
	key, made, replaced, err := a.SealKey()
	if errors.Is(err, ErrSealKeyLasting) {
		a.sealWait(now, agentproto.SealKeyResign)
	}
	if err != nil {
		a.sealFailed("the computer's sealing key can't be had: nothing can be sealed to this computer", err)
		return
	}
	switch {
	case made && replaced != "":
		a.Log.Warn("the sealing key was made anew in the TPM: the one of its name wasn't wmanager's; what was sealed to "+
			"it can't be opened", "why", replaced)
	case made:
		a.Log.Info("the sealing key was made in the TPM")
	}
	k, err := a.Client.SignSealKey(key, now)
	if err != nil {
		a.sealFailed("the sealing key couldn't be signed", err)
		return
	}
	a.sealErr = ""
	switch err := a.Client.SendSealKey(ctx, k); client.Status(err) {
	case 0:
		if err != nil {
			a.sealWait(now, time.Minute) // the server not reached: soon again
			return
		}
		a.sealGiven, a.sealAt, a.sealTry = key, now, time.Time{}
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusNotFound:
		a.sealGiven, a.sealAt, a.sealTry = key, now, time.Time{}
		a.Log.Warn("a sealing key the server won't take; not given again for a while", "why", err.Error())
	default:
		a.sealWait(now, time.Minute) // the server busy or failing: soon again
	}
}

// receivers are the computers of those ids to seal to (v1.5, part 45a-3), by id: their sealing keys as the server
// passes them on (asked agentproto.MaxSealKeys at a time; none asked for none), each checked against its id
// (seal.CheckKey). The ids are the caller's, as the state it verified
// names them; those of which the server has no key that checks are missing.
func (a *Agent) receivers(ctx context.Context, ids []string) (map[string]seal.Receiver, []string, error) {
	var keys []agentproto.SignedSealKey
	for i := 0; i < len(ids); i += agentproto.MaxSealKeys { // asked at most MaxSealKeys at once
		part, err := a.Client.SealKeys(ctx, ids[i:min(i+agentproto.MaxSealKeys, len(ids))])
		if err != nil {
			return nil, nil, err
		}
		keys = append(keys, part...)
	}
	now := a.now()
	got, twice := map[string]seal.Receiver{}, map[string]bool{}
	for _, k := range keys {
		if !slices.Contains(ids, k.Computer) {
			continue // not asked: the server's, not the caller's
		}
		if _, seen := got[k.Computer]; seen || twice[k.Computer] {
			delete(got, k.Computer) // the server's two answers: neither taken
			if !twice[k.Computer] {
				a.Log.Warn("the server passed on two sealing keys of a computer: not sealed to", "computer", k.Computer)
			}
			twice[k.Computer] = true
			continue
		}
		r, err := seal.CheckKey(k.Computer, k.ComputerKey, k.SealKey, now)
		if err != nil {
			a.Log.Warn("a sealing key the server passed on doesn't check: not sealed to", "computer", k.Computer, "why", err.Error())
			twice[k.Computer] = true // nor a later one of the answer
			continue
		}
		got[k.Computer] = r
	}
	var missing []string
	for _, id := range ids {
		if _, ok := got[id]; !ok && !slices.Contains(missing, id) {
			missing = append(missing, id)
		}
	}
	return got, missing, nil
}
