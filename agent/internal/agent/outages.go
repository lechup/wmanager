package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
)

// A computer's outages (v1.4, docs/v1.4.md "38 Network devices and the internet link", part 38c): while it is in
// signed networks, the polls that get no answer at all (not the server's, nor a proxy's: those reached it) are noted,
// from the first to the last, with the networks it was in; once a poll is answered again, the stretch is given to the
// server, which tells from all its computers whether the network's link was down. Kept in OutagesFile, so a restart
// (the computer shut down during it) ends the stretch rather than losing it.

// OutagesFile keeps the outage going on and those to give (in the agent's folder).
const OutagesFile = "outages.json"

// outagesKept is OutagesFile's: the outage going on (its first and last failure so far), and those to give.
type outagesKept struct {
	Now    *agentproto.Outage  `json:"now,omitzero"`
	ToGive []agentproto.Outage `json:"to_give"`
}

// OutagesEvery is how long the agent waits to give the outages again after the server didn't take them.
const OutagesEvery = 5 * time.Minute

// outages is the outages' state, used by Run's loop only: whether the last poll reached the server, and when the
// outages were last given and not taken.
type outages struct {
	loaded  bool
	kept    outagesKept
	reached bool
	failed  time.Time
}

// loadOutages reads OutagesFile once: an outage going on when the agent stopped ends there.
func (a *Agent) loadOutages() {
	if a.outages.loaded {
		return
	}
	a.outages.loaded = true
	var k outagesKept
	if err := read(a.Dir, OutagesFile, &k); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			a.Log.Warn("couldn't read the outages noted: starting anew", "err", err)
		}
		return
	}
	if k.ToGive != nil && !agentproto.ValidOutages(k.ToGive) {
		k.ToGive = nil
	}
	a.outages.kept = outagesKept{ToGive: k.ToGive}
	if k.Now != nil {
		a.endOutage(*k.Now)
	}
	a.keepOutages()
}

// notePoll notes how a poll went: the server reached (answered, refused, or what it sent refused or not kept), or
// not at all (no answer: the server's name not found, no connection, a connection cut or timed out), or neither
// (stopping; a request that couldn't be made, as a key that doesn't sign; a TLS handshake refused, as a firewall
// looking into HTTPS does: something answered).
func (a *Agent) notePoll(ctx context.Context, err error) {
	switch {
	case ctx.Err() != nil:
	case err == nil || errors.Is(err, ErrRefused) || errors.Is(err, ErrKeep) || client.Status(err) != 0:
		a.noteReached()
	case unreached(err):
		a.noteUnreached(a.now().UTC().Round(0)) // the wall clock's, as the server reads it (no monotonic reading)
	}
}

// unreached says whether a request's error is that the server gave no answer: a request sent (an HTTP client's
// error) that timed out, or failed in the network (a DNS lookup, a connection, a read or write).
func unreached(err error) bool {
	var u *url.Error
	if !errors.As(err, &u) {
		return false
	}
	var op *net.OpError
	var dns *net.DNSError
	return u.Timeout() || errors.As(u.Err, &op) || errors.As(u.Err, &dns)
}

// noteUnreached notes a poll that got no answer at that time, in the networks the poll told: an outage begins, or
// goes on; in other networks, or past agentproto.OutageGap after its last failure (the computer asleep), the one going
// on ends and another begins; in none, it ends.
func (a *Agent) noteUnreached(at time.Time) {
	a.loadOutages()
	a.outages.reached = false
	a.mu.Lock()
	var networks []string
	if a.networksNow != nil {
		for _, n := range a.networksNow.Networks {
			networks = append(networks, n.ID)
		}
	}
	a.mu.Unlock()
	now := a.outages.kept.Now
	switch {
	case now != nil && slices.Equal(now.Networks, networks) && at.After(now.To) && at.Sub(now.To) <= agentproto.OutageGap:
		now.To, now.Fails = at, now.Fails+1
	default:
		if now != nil {
			a.endOutage(*now)
		}
		a.outages.kept.Now = nil
		if len(networks) > 0 {
			a.outages.kept.Now = &agentproto.Outage{From: at, To: at, Fails: 1, Networks: networks}
		}
	}
	a.keepOutages()
}

// noteReached notes a poll the server (or a proxy before it) answered: the outage going on ends.
func (a *Agent) noteReached() {
	a.loadOutages()
	a.outages.reached = true
	if now := a.outages.kept.Now; now != nil {
		a.endOutage(*now)
		a.outages.kept.Now = nil
		a.keepOutages()
	}
}

// endOutage keeps an outage that ended to give, when it is one to tell (agentproto.ValidOutages: OutageLeast long,
// two failures or more, after the one before; a clock set back meanwhile makes it not one): MaxOutages at most, the
// oldest dropped.
func (a *Agent) endOutage(o agentproto.Outage) {
	a.outages.kept.Now = nil
	give := append(slices.Clone(a.outages.kept.ToGive), o)
	if !agentproto.ValidOutages(give[max(len(give)-2, 0):]) {
		return
	}
	if len(give) > agentproto.MaxOutages {
		give = give[len(give)-agentproto.MaxOutages:]
	}
	a.outages.kept.ToGive = give
	a.Log.Info("the server couldn't be reached for a while", "from", o.From, "to", o.To, "failures", o.Fails)
}

// keepOutages writes OutagesFile (a failure logged: the outages kept in memory still).
func (a *Agent) keepOutages() {
	if err := write(a.Dir, OutagesFile, a.outages.kept); err != nil {
		a.Log.Warn("couldn't write the outages noted", "err", err)
	}
}

// shipOutages gives the server the outages to give, once a poll reached it: given, or refused for good (a server
// that doesn't take them, 404; or doesn't take these, 400 or 413), they are dropped; else given again OutagesEvery
// later.
func (a *Agent) shipOutages(ctx context.Context) {
	a.loadOutages()
	give := a.outages.kept.ToGive
	if len(give) == 0 || !a.outages.reached || a.now().Sub(a.outages.failed).Abs() < OutagesEvery {
		return
	}
	err := a.Client.SendOutages(ctx, give)
	switch status := client.Status(err); {
	case err == nil:
	case status == http.StatusNotFound || status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge:
		a.Log.Warn("the server didn't take the outages noted: dropped", "err", err)
	default:
		if ctx.Err() == nil {
			a.outages.failed = a.now()
			a.Log.Debug("couldn't give the outages noted; again later", "err", err)
		}
		return
	}
	a.outages.kept.ToGive = nil
	a.keepOutages()
}
