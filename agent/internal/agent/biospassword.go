package agent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// Each computer's own BIOS password (v1.4, part 33c-2; decided 2026-12-19, docs/v1.4.md "Drivers and BIOS"): the
// agent makes it, keeps it sealed for SYSTEM in its folder beside the one the BIOS has (its current one), and sends a
// new one to the server before the library's item bios-password sets it, through the command wmanager-agent
// bios-password, which gives the item the two once the server holds the new one. The item tells the command when the
// BIOS took it, which makes it the current one. The service compares its current one with the id its poll says the
// server holds: it gives its own again when they differ (the server's restored from a backup), and asks for the
// server's when it holds none (a computer enrolled again, which an administrator gave its record); the server keeps
// the newer, giving its own to an agent holding an older one (its disk restored from a backup). A password is never
// logged.

// BIOSPasswordFile is what the agent keeps of the computer's own BIOS password: JSON, sealed for SYSTEM (DPAPI).
const BIOSPasswordFile = "bios-password.dat"

// BIOSPasswordEvery is how often at most the service reads the kept passwords, giving its current one again, or asking
// for the server's, when its poll says the server's differs (one that failed is tried again then).
const BIOSPasswordEvery = 5 * time.Minute

// ErrBIOSPasswordPending is a new password the server doesn't hold yet (not reached, or not taken): the item exits 75,
// its next run taking the same one.
var ErrBIOSPasswordPending = errors.New("agent: the server doesn't hold the new BIOS password yet")

// ErrBIOSPasswordUnknown is a password the BIOS took that isn't the pending one.
var ErrBIOSPasswordUnknown = errors.New("agent: not the pending BIOS password")

// ErrBIOSPasswordUntold is one the BIOS took, kept as the current one, that the server wasn't told of yet: the service
// tells it at its next round.
var ErrBIOSPasswordUntold = errors.New("agent: the BIOS password kept, the server not told yet")

// BIOSWait is how long the command waits for the service's change of the kept passwords (BIOSLock) to end; the
// service doesn't wait for the command's: it tries again at its next round.
const BIOSWait = time.Minute

// biosShipFor is how long at most the service's change holds the lock, the server's answers included: less than
// BIOSWait.
const biosShipFor = 30 * time.Second

// lockBIOS takes the lock of the kept passwords (Agent.LockBIOS; none in the tests' agents).
func (a *Agent) lockBIOS(wait time.Duration) (func(), error) {
	if a.LockBIOS == nil {
		return func() {}, nil
	}
	return a.LockBIOS(wait)
}

// BIOSPasswords is BIOSPasswordFile: the one the BIOS has (with when it took it), and a new one, whose outcome isn't
// known until the item says (the item tries both in turn); PendingHeld: the server holds the pending one;
// CurrentUntold: the BIOS took the current one, the server not told yet (the agent's then, whatever the server's);
// Earlier: ones the BIOS may have still, the agent's only (one it took, told after the server's current one: the
// agent's disk maybe restored, or the computer's clock behind; its own pending one when the server gave another), tried
// last, never set again, until the BIOS takes a pending one. CurrentGiven, PendingGiven: the current or the pending
// one is one another computer gave the server (agentproto.BIOSPasswordAnswer.GivenOther: a computer enrolled again,
// given its record; part 33c-4): the item changes it to a new one (the pending one once the BIOS took it). Not for the
// computer's own given back (its disk restored: the newer one stays, nothing changed).
type BIOSPasswords struct {
	Current       *agentproto.BIOSPassword  `json:"current,omitzero"`
	Pending       *agentproto.BIOSPassword  `json:"pending,omitzero"`
	PendingHeld   bool                      `json:"pending_held,omitzero"`
	CurrentUntold bool                      `json:"current_untold,omitzero"`
	Earlier       []agentproto.BIOSPassword `json:"earlier,omitzero"`
	CurrentGiven  bool                      `json:"current_given,omitzero"`
	PendingGiven  bool                      `json:"pending_given,omitzero"`
}

// BIOSPasswordID is a password by its id only.
type BIOSPasswordID struct {
	ID string `json:"id"`
}

// HeldBIOSPasswords is what the command's held prints: the current one whole, the pending and the earlier ones by
// their ids only.
type HeldBIOSPasswords struct {
	Current *agentproto.BIOSPassword `json:"current,omitzero"`
	Pending *BIOSPasswordID          `json:"pending,omitzero"`
	Earlier []BIOSPasswordID         `json:"earlier,omitzero"`
}

func (a *Agent) readBIOSPasswords() (BIOSPasswords, error) {
	var out BIOSPasswords
	b, err := os.ReadFile(filepath.Join(a.Dir, BIOSPasswordFile))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	} else if err != nil {
		return out, err
	}
	if a.Unprotect != nil {
		if b, err = a.Unprotect(b); err != nil {
			return out, fmt.Errorf("unsealing the BIOS password: %w", err)
		}
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, fmt.Errorf("%s: not as the agent writes it", BIOSPasswordFile) // the error could quote it
	}
	return out, nil
}

func (a *Agent) writeBIOSPasswords(p BIOSPasswords) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if b, err = a.protect(b); err != nil {
		return fmt.Errorf("sealing the BIOS password: %w", err)
	}
	return writeRaw(a.Dir, BIOSPasswordFile, b)
}

// same says whether two passwords are one: the id, the password, when the BIOS took it.
func same(x, y *agentproto.BIOSPassword) bool {
	return x != nil && y != nil && x.ID == y.ID && x.Password == y.Password && x.Taken.Equal(y.Taken)
}

// takeGiven keeps what the server gave in place of the agent's own: its current one, and its pending one (its
// outcome not known), which the server holds, each marked given when another computer gave it. A current one given
// with no pending one is newer than all the agent holds (the server gives its own only to an agent holding none or an
// older one: its disk restored): the agent's pending and earlier ones go, never set again. The agent's own pending
// one, the server holding its current one but not that, is kept to be sent again (the server's restored: it may be in
// the BIOS). Whether anything changed.
func takeGiven(p *BIOSPasswords, ans agentproto.BIOSPasswordAnswer) bool {
	changed := false
	if g := ans.Given; g != nil && !same(p.Current, g) {
		c := *g
		p.Current, p.CurrentUntold, p.CurrentGiven, changed = &c, false, ans.GivenOther, true
		if ans.GivenPending == nil && (p.Pending != nil || len(p.Earlier) > 0) {
			p.Pending, p.PendingHeld, p.PendingGiven, p.Earlier = nil, false, false, nil
		}
	}
	if g := ans.GivenPending; g != nil {
		if !same(p.Pending, g) || !p.PendingHeld {
			var own *agentproto.BIOSPassword
			if p.Pending != nil && p.PendingHeld && p.Pending.ID != g.ID {
				own = p.Pending // the server held it: maybe set while its record was given (a computer enrolled again)
			}
			pend := *g
			p.Pending, p.PendingHeld, p.PendingGiven, changed = &pend, true, ans.GivenPendingOther, true
			if own != nil {
				addEarlier(p, *own)
			}
		}
	} else if p.Pending != nil && p.PendingHeld && ans.Pending != p.Pending.ID {
		p.PendingHeld, changed = false, true // the server's not it (restored): sent again by the command
	}
	if p.Current != nil && p.Pending != nil && p.Current.ID == p.Pending.ID {
		p.Pending, p.PendingHeld = nil, false
	}
	return changed
}

// addEarlier keeps one the BIOS may have as an earlier one (tried last, never set again), unless the agent holds it
// already.
func addEarlier(p *BIOSPasswords, e agentproto.BIOSPassword) {
	held := func(x *agentproto.BIOSPassword) bool { return x != nil && x.ID == e.ID }
	if held(p.Current) || held(p.Pending) || slices.ContainsFunc(p.Earlier, func(x agentproto.BIOSPassword) bool { return x.ID == e.ID }) {
		return
	}
	e.Taken = time.Time{}
	p.Earlier = append(p.Earlier, e)
}

// BIOSPassword is the command's (wmanager-agent bios-password, run as SYSTEM by the library's items): the current and
// the pending one. Each run it first gives the server its current one (nothing changes when the server's is the same),
// or asks holding none, keeping what the server gives: so one made before its disk was restored isn't sent beside the
// server's newer one, and a computer enrolled again learns its record's. A new pending one is made, and kept before it is sent, when there is none
// and no current one, or fresh asks for one (the job bios-password-new, a new one after a BIOS update), or the BIOS
// may have an earlier one, or the current one is one another computer gave (a computer enrolled again, part 33c-4);
// the pending one is given only once the server holds it, else ErrBIOSPasswordPending.
func (a *Agent) BIOSPassword(ctx context.Context, fresh bool) (BIOSPasswords, error) {
	unlock, err := a.lockBIOS(BIOSWait)
	if err != nil {
		return BIOSPasswords{}, fmt.Errorf("%w: %w", ErrBIOSPasswordPending, err)
	}
	defer unlock()
	p, err := a.readBIOSPasswords()
	if err != nil {
		return BIOSPasswords{}, err
	}
	told := false // the server's compared already
	if p.CurrentUntold && p.Current != nil {
		// Told first: a pending one sent now would take the place of the server's, maybe this one
		switch err := a.tellCurrent(ctx, &p, false); {
		case err == nil, errors.Is(err, ErrBIOSPasswordPending): // the server's newer: a new one made below
			told = true
		case errors.Is(err, ErrBIOSPasswordUntold):
			if fresh || p.Pending != nil {
				return BIOSPasswords{}, fmt.Errorf("%w: %w", ErrBIOSPasswordPending, err)
			}
			return p, nil
		default:
			return BIOSPasswords{}, err
		}
	}
	none := p.Current == nil && p.Pending == nil
	var ans agentproto.BIOSPasswordAnswer
	if !told {
		in := agentproto.BIOSPasswordSend{Current: p.Current, Ask: p.Current == nil}
		if in.Ask {
			in.Pending = p.Pending // the one it holds: given back, nothing given away (none held: kept, else ignored)
		}
		ans, err = a.Client.SendBIOSPassword(ctx, in)
	}
	switch {
	case told:
	case err != nil && (none || p.Pending != nil && !p.PendingHeld):
		return BIOSPasswords{}, fmt.Errorf("%w: %w", ErrBIOSPasswordPending, err)
	case err != nil: // not reached: what it holds, the server holding it too, given all the same
	case none && ans.Given == nil && ans.GivenPending == nil && (ans.Current != "" || ans.Pending != ""):
		return BIOSPasswords{}, ErrBIOSPasswordPending // held, not given: a computer marked lost
	case takeGiven(&p, ans):
		if err := a.writeBIOSPasswords(p); err != nil {
			return BIOSPasswords{}, err
		}
	}
	if p.Pending == nil && (p.Current == nil || fresh || len(p.Earlier) > 0 || p.CurrentGiven) {
		np, err := agentproto.NewBIOSPassword()
		if err != nil {
			return BIOSPasswords{}, err
		}
		p.Pending, p.PendingHeld, p.PendingGiven = &np, false, false
		if err := a.writeBIOSPasswords(p); err != nil {
			return BIOSPasswords{}, err
		}
	}
	if p.Pending != nil && !p.PendingHeld {
		ans, err := a.Client.SendBIOSPassword(ctx, agentproto.BIOSPasswordSend{Pending: p.Pending})
		if err != nil {
			return BIOSPasswords{}, fmt.Errorf("%w: %w", ErrBIOSPasswordPending, err)
		}
		if ans.Pending != p.Pending.ID { // not taken (a computer marked lost)
			return BIOSPasswords{}, ErrBIOSPasswordPending
		}
		p.PendingHeld = true
		if err := a.writeBIOSPasswords(p); err != nil {
			return BIOSPasswords{}, err
		}
	}
	return p, nil
}

// BIOSPasswordTaken is the command's when the item says the BIOS took a password: the pending one of that id becomes
// the current one, kept, then given to the server (one not given now, the service gives at its next round:
// ErrBIOSPasswordUntold, the password kept all the same). The BIOS has it: a current one the server says is newer
// (the computer's clock behind) doesn't take its place; it is given again as newer than the server's. The current
// one's id changes nothing; another, ErrBIOSPasswordUnknown.
func (a *Agent) BIOSPasswordTaken(ctx context.Context, id string) error {
	unlock, err := a.lockBIOS(BIOSWait)
	if err != nil {
		return err
	}
	defer unlock()
	p, err := a.readBIOSPasswords()
	if err != nil {
		return err
	}
	switch {
	case p.Current != nil && p.Current.ID == id:
		return nil
	case p.Pending == nil || p.Pending.ID != id:
		return ErrBIOSPasswordUnknown
	}
	c := *p.Pending
	c.Taken = a.now().UTC().Truncate(time.Microsecond) // as the server keeps it
	// the record's pending one given (a computer enrolled again): changed to a new one as well
	p.Current, p.Pending, p.PendingHeld, p.CurrentUntold, p.Earlier = &c, nil, false, true, nil
	p.CurrentGiven, p.PendingGiven = p.PendingGiven, false
	if err := a.writeBIOSPasswords(p); err != nil {
		return err
	}
	return a.tellCurrent(ctx, &p, true)
}

// BIOSPasswordHeld is the command's held (part 33c-4: the library's items that set the BIOS, wake-on-lan): what the
// agent holds, nothing made, asked or sent; the pending and the earlier ones by their ids only.
func (a *Agent) BIOSPasswordHeld() (HeldBIOSPasswords, error) {
	unlock, err := a.lockBIOS(BIOSWait)
	if err != nil {
		return HeldBIOSPasswords{}, err
	}
	defer unlock()
	p, err := a.readBIOSPasswords()
	if err != nil {
		return HeldBIOSPasswords{}, err
	}
	h := HeldBIOSPasswords{Current: p.Current}
	if p.Pending != nil {
		h.Pending = &BIOSPasswordID{ID: p.Pending.ID}
	}
	for _, e := range p.Earlier {
		h.Earlier = append(h.Earlier, BIOSPasswordID{ID: e.ID})
	}
	return h, nil
}

// BIOSPasswordProblem is the command's problem (part 33c-4): tells the server why the library's item can't set the
// computer's own one (agentproto.BIOSPasswordProblems), "" none now. Not kept: the item says it again at its next run.
func (a *Agent) BIOSPasswordProblem(ctx context.Context, problem string) error {
	if !agentproto.ValidBIOSPasswordProblem(problem) {
		return fmt.Errorf("agent: not a BIOS password problem: %q", problem)
	}
	_, err := a.Client.SendBIOSPassword(ctx, agentproto.BIOSPasswordSend{Problem: &problem})
	return err
}

// tellCurrent tells the server the current one the BIOS took (p.CurrentUntold), kept first; then it isn't untold
// any more. The server saying its own is newer: sure (the item said the BIOS took it just now), it is told again as
// newer than the server's (the computer's clock behind); else (kept untold: maybe the agent's disk restored from a
// copy made before it was told, the BIOS having taken the server's since, or the clock behind) the server's becomes
// the current one, with its pending one (maybe the BIOS's: set, its taking not told), and this one an earlier one,
// tried last, never set again: the item's next run sets the pending one or a new one (ErrBIOSPasswordPending).
// ErrBIOSPasswordUntold when the server doesn't hold it.
func (a *Agent) tellCurrent(ctx context.Context, p *BIOSPasswords, sure bool) error {
	c := *p.Current
	ans, err := a.Client.SendBIOSPassword(ctx, agentproto.BIOSPasswordSend{Current: &c})
	if err == nil && ans.Current != c.ID && ans.Given != nil && !sure {
		takeGiven(p, ans)
		p.CurrentUntold = false
		addEarlier(p, c)
		if err := a.writeBIOSPasswords(*p); err != nil {
			return err
		}
		return ErrBIOSPasswordPending
	}
	if err == nil && ans.Current != c.ID && ans.Given != nil {
		c.Taken = ans.Given.Taken.Add(time.Second).UTC()
		if now := a.now().UTC().Truncate(time.Microsecond); now.After(c.Taken) {
			c.Taken = now
		}
		p.Current = &c
		if err := a.writeBIOSPasswords(*p); err != nil {
			return err
		}
		ans, err = a.Client.SendBIOSPassword(ctx, agentproto.BIOSPasswordSend{Current: &c})
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBIOSPasswordUntold, err)
	}
	if ans.Current != c.ID {
		return ErrBIOSPasswordUntold
	}
	p.CurrentUntold = false
	return a.writeBIOSPasswords(*p)
}

// noteBIOSPassword keeps the id the poll said the server holds (nil: not said: a server before v1.4, not known, or
// a computer marked lost, which changes none).
func (a *Agent) noteBIOSPassword(id *string) {
	a.biosHeld = nil
	if id != nil {
		held := *id
		a.biosHeld = &held
	}
}

// shipBIOSPassword gives the server the agent's current one when the server's differs, or asks for the server's when
// the agent holds none, and keeps what the server gives; it tells the server one the BIOS took that it wasn't told
// of, also when the poll doesn't say the server's (a computer marked lost: the server takes its own pending one). At
// most every BIOSPasswordEvery, the file read then.
func (a *Agent) shipBIOSPassword(ctx context.Context) {
	if a.Client == nil {
		return
	}
	now := a.now()
	if !a.biosAt.IsZero() && now.Sub(a.biosAt) < BIOSPasswordEvery && !now.Before(a.biosAt) {
		return
	}
	// The command's change first: this round's skipped, the next one compares again
	unlock, err := a.lockBIOS(0)
	if err != nil {
		return
	}
	defer unlock()
	a.biosAt = now
	p, err := a.readBIOSPasswords()
	if err != nil {
		a.Log.Warn("couldn't read the BIOS password kept", "err", err)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, biosShipFor)
	defer cancel()
	if p.CurrentUntold && p.Current != nil {
		took := p.Current.ID
		switch err := a.tellCurrent(ctx, &p, false); {
		case errors.Is(err, ErrBIOSPasswordPending):
			a.Log.Warn("the server holds a newer BIOS password: the one the BIOS took kept as an earlier one", "id", took,
				"server", p.Current.ID)
		case err != nil:
			a.Log.Warn("couldn't tell the server the BIOS password the BIOS took", "err", err)
		}
		return
	}
	mine := ""
	if p.Current != nil {
		mine = p.Current.ID
	}
	if a.biosHeld == nil || mine == *a.biosHeld {
		return
	}
	in := agentproto.BIOSPasswordSend{Current: p.Current, Ask: p.Current == nil}
	ans, err := a.Client.SendBIOSPassword(ctx, in)
	if err != nil {
		a.Log.Warn("couldn't give the server the BIOS password", "err", err)
		return
	}
	held := ans.Current
	a.biosHeld = &held
	if takeGiven(&p, ans) {
		if err := a.writeBIOSPasswords(p); err != nil {
			a.Log.Error("couldn't keep the BIOS password the server gave", "err", err)
			return
		}
		a.Log.Info("took the BIOS password the server holds", "id", ans.Current)
	}
}
