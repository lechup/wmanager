package agent

import (
	"errors"
	"os"
	"slices"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/verify"
)

// The agent's refusals of signed statements (v1.3, requirement 21; docs/v1.3.md "21 Export to a SIEM"): a signature
// that doesn't verify, a key not in the admin list or without the right, a state older than the one held, a statement
// not for this computer; not a job past its expiry, which is normal. Each is a security event of the agent's own
// (agentproto.EventRefused, in its own log, agentproto.AgentLog, with records numbered here), given to the server
// with the ones read from Windows' logs, once a statement (its hash remembered): the server offers a refused state
// again at each poll.

// RefusedFile is what the agent keeps of its refusals: those not given yet, the next record, the statements seen.
const RefusedFile = "refused.json"

// MaxRefusedQueued is how many refusals wait at most to be given (the rest counted, dropped); MaxRefusedSeen how many
// statements' hashes are remembered.
const (
	MaxRefusedQueued = 100
	MaxRefusedSeen   = 500
)

// refusedKept is RefusedFile. Next is the next record: at least the time of the refusal in microseconds, so a record
// isn't one the server has of an earlier file (removed, or an older copy put back).
type refusedKept struct {
	Next    int64                      `json:"next"`
	Queue   []agentproto.SecurityEvent `json:"queue,omitzero"`
	Seen    []string                   `json:"seen,omitzero"`
	Dropped int                        `json:"dropped,omitzero"`
}

// The kinds of statements a refusal names (its "what").
const (
	RefusedAdmins = "admins" // an admin list
	RefusedState  = "state"
	RefusedMark   = "mark" // a lost computer's mark
	RefusedJob    = "job"
	RefusedStop   = "stop" // a job's signed stop
	// RefusedStatement is a statement handed as a job that isn't one (no id to tell its run by): no run's alert comes
	RefusedStatement = "statement"
)

// noteRefused keeps a refusal of a signed statement, to give the server: what it is, why, the statement (its hash),
// and its key. One statement once.
func (a *Agent) noteRefused(what string, s verify.Signed, why string) {
	hash := statementHash(s)
	a.refusedMu.Lock()
	defer a.refusedMu.Unlock()
	var k refusedKept
	if err := read(a.Dir, RefusedFile, &k); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.Log.Warn("the refusals not given yet can't be read: started anew", "err", err)
		k = refusedKept{}
	}
	if slices.Contains(k.Seen, hash) {
		return
	}
	// Numbered from now at least (in microseconds): a file removed, or an older one put back (a snapshot), gives no
	// record the server has
	k.Next = max(k.Next, a.now().UnixMicro())
	k.Seen = append(k.Seen, hash)
	if len(k.Seen) > MaxRefusedSeen {
		k.Seen = k.Seen[len(k.Seen)-MaxRefusedSeen:]
	}
	e := cleanEvent(agentproto.SecurityEvent{Kind: agentproto.EventRefused, At: a.now().UTC(), Log: agentproto.AgentLog, ID: 1,
		Record: k.Next, Fields: map[string]string{"what": what, "why": why, "statement": hash, "signer": s.Key}})
	k.Next++
	if len(k.Queue) >= MaxRefusedQueued {
		k.Dropped++
	} else {
		k.Queue = append(k.Queue, e)
	}
	if err := write(a.Dir, RefusedFile, &k); err != nil {
		a.Log.Warn("couldn't keep a refusal to give the server", "what", what, "err", err)
	}
	a.Log.Warn("a signed statement refused", "what", what, "why", why, "statement", hash)
}

// refusedToGive are the refusals waiting (at most max), and those dropped over MaxRefusedQueued.
func (a *Agent) refusedToGive(max int) ([]agentproto.SecurityEvent, int) {
	a.refusedMu.Lock()
	defer a.refusedMu.Unlock()
	var k refusedKept
	if err := read(a.Dir, RefusedFile, &k); err != nil {
		return nil, 0
	}
	return slices.Clone(k.Queue[:min(max, len(k.Queue))]), k.Dropped
}

// refusedGiven forgets the refusals the server took: those up to the record through, and the dropped counted.
func (a *Agent) refusedGiven(through int64, dropped int) {
	if through == 0 && dropped == 0 {
		return
	}
	a.refusedMu.Lock()
	defer a.refusedMu.Unlock()
	var k refusedKept
	if err := read(a.Dir, RefusedFile, &k); err != nil {
		return
	}
	k.Queue = slices.DeleteFunc(k.Queue, func(e agentproto.SecurityEvent) bool { return e.Record <= through })
	k.Dropped = max(0, k.Dropped-dropped)
	if err := write(a.Dir, RefusedFile, &k); err != nil {
		a.Log.Warn("couldn't keep the refusals given", "err", err)
	}
}
