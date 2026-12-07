package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/lechup/wmanager/verify"
)

// A lost computer's marks (v1.2, requirement 30; decided 2026-12-05, docs/v1.2.md "30 A lost computer"): the agent
// asks for its marks at each poll (the signing time of the newest it holds), takes a newer one only when it checks
// against the chain held (signed by an administrator of the admin list it names and of every one since, of this
// company and this computer), keeps it (MarkFile), and acts on it itself (ActOnMark: the platform's, built in, not
// the payload's, which a server could withhold): its standing mark is the one held while it still checks; one an
// admin list ended stands no more (nor does an older one come back) until a newer one is signed. A mark raises the
// jobs' time floor as any statement does.

// MarkFile is the newest mark the agent took.
const MarkFile = "mark.json"

// heldMark is what MarkFile keeps.
type heldMark struct {
	Signed verify.Signed `json:"signed"`
}

// markOf checks a mark kept against the chain: the longest start of the chain it checks under (its signature checked
// before it is read), of this computer. ok: it checks under one (taken once, then); stands: under the whole chain.
func markOf(chain *verify.Chain, computer string, s verify.Signed) (m *verify.Mark, stands, ok bool) {
	for i := len(chain.Lists); i >= 1; i-- {
		start := &verify.Chain{Company: chain.Company, Lists: chain.Lists[:i], Signed: chain.Signed[:i]}
		if m, err := start.VerifyMark(s); err == nil {
			return m, i == len(chain.Lists), m.Computer == computer
		}
	}
	return nil, false, false
}

// loadMark reads the mark kept, checked against the chain held; none (or one that doesn't check: a file not the
// agent's) is none.
func (a *Agent) loadMark() {
	var hm heldMark
	if err := read(a.Dir, MarkFile, &hm); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			a.Log.Warn("the mark kept can't be read: none held", "err", err)
		}
		return
	}
	if m, stands, ok := markOf(a.chain, a.Identity.Computer, hm.Signed); ok {
		a.mark, a.markAt, a.markStands = &hm.Signed, m.SignedAt, stands
		a.markDue = true // acted on again at the start
	}
}

// markAfter is the poll's mark_after: the newest mark's signing time (zero: none), nil when the agent can't act on
// marks (it asks for none: the panel would show it takes them).
func (a *Agent) markAfter() *time.Time {
	if a.ActOnMark == nil {
		return nil
	}
	at := a.markAt
	return &at
}

// takeMark takes a mark the server gave: checked against the chain (with the lists of the same answer), this
// computer's, signed after the one held.
func (a *Agent) takeMark(chain *verify.Chain, s verify.Signed) error {
	m, err := chain.VerifyMark(s)
	if err != nil {
		return err
	}
	if m.Computer != a.Identity.Computer {
		return errors.New("a mark of another computer")
	}
	if !m.SignedAt.After(a.markAt) {
		return fmt.Errorf("a mark signed %s, not after the one held (%s)", m.SignedAt.UTC().Format(time.RFC3339),
			a.markAt.UTC().Format(time.RFC3339))
	}
	if err := write(a.Dir, MarkFile, &heldMark{Signed: s}); err != nil {
		return fmt.Errorf("%w: %w", ErrKeep, err)
	}
	a.mark, a.markAt, a.markStands, a.markDue = &s, m.SignedAt, true, true
	a.Log.Warn("a mark taken", "type", m.Type, "action", m.Action, "signed_at", m.SignedAt)
	a.raiseFloor(m.SignedAt)
	return nil
}

// recheckMark checks the mark held against a longer chain: an admin list that dropped its signer's key ends it.
func (a *Agent) recheckMark(chain *verify.Chain) {
	if a.mark == nil {
		return
	}
	_, stands, _ := markOf(chain, a.Identity.Computer, *a.mark)
	if stands != a.markStands {
		a.markStands, a.markDue = stands, true
		if !stands {
			a.Log.Warn("the mark held ended: an admin list dropped the key that signed it")
		}
	}
}

// StandingMark is the computer's standing mark: the newest taken while it checks against the chain held (nil: none).
func (a *Agent) StandingMark() *verify.Mark {
	if a.mark == nil || !a.markStands {
		return nil
	}
	m, err := verify.ParseMark(a.mark.Statement) // checked when taken, and against the chain held since
	if err != nil {
		return nil
	}
	return m
}

// actOnMark has the platform act on the standing mark when it changed (or the agent started with one): once done, not
// again until it changes; tried again at the next round when it fails.
func (a *Agent) actOnMark(ctx context.Context) {
	a.mu.Lock()
	due, m := a.markDue, a.StandingMark()
	a.mu.Unlock()
	if !due || a.ActOnMark == nil {
		return
	}
	if err := a.ActOnMark(ctx, m); err != nil {
		a.Log.Error("couldn't act on the computer's mark; again at the next round", "err", err)
		return
	}
	a.mu.Lock()
	a.markDue = false
	a.mu.Unlock()
}
