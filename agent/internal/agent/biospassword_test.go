package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
)

// offline is a transport that never reaches the server.
type offline struct{}

func (offline) RoundTrip(*http.Request) (*http.Response, error) { return nil, errors.New("no network") }

// biosAgent is an enrolled agent on the server's clock, its BIOS password sealed by a stand-in for DPAPI.
func biosAgent(t *testing.T, co *company) *Agent {
	t.Helper()
	a := enrolled(t, co)
	a.Clock, a.Client.Now = co.srv.Now, co.srv.Now
	xor := func(b []byte) []byte {
		out := make([]byte, len(b))
		for i, c := range b {
			out[i] = c ^ 0x5a
		}
		return out
	}
	a.Protect = func(b []byte) ([]byte, error) { return append([]byte("sealed:"), xor(b)...), nil }
	a.Unprotect = func(b []byte) ([]byte, error) {
		if !bytes.HasPrefix(b, []byte("sealed:")) {
			return nil, errors.New("not sealed")
		}
		return xor(b[len("sealed:"):]), nil
	}
	return a
}

func polled(t *testing.T, srv *servertest.Server, a *Agent) *string {
	t.Helper()
	srv.Advance(time.Second) // a poll the same as the one before, at the same time, is a replay
	n, err := a.Client.Poll(context.Background(), len(a.Held.Lists), verify.Position{Admins: a.Held.Admins, Serial: a.Held.Serial}, "",
		verify.Position{}, -1, -1, -1, nil, nil, -1)
	if err != nil {
		t.Fatal(err)
	}
	a.noteBIOSPassword(n.BIOSPassword)
	return n.BIOSPassword
}

func kept(t *testing.T, a *Agent) BIOSPasswords {
	t.Helper()
	p, err := a.readBIOSPasswords()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The command (v1.4, part 33c-2): a new one made, kept sealed and sent before it is given; the same one again until
// the BIOS took it, then the current one, given the server; a new one only when asked for; one the server couldn't
// be given kept for the next run (the item exits 75), one the BIOS took the server wasn't told of given by the
// service, its poll saying the server's differs.
func TestBIOSPasswordCommand(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	a := biosAgent(t, newCompany(t, srv, "Acme"))
	if held := polled(t, srv, a); held == nil || *held != "" {
		t.Fatalf("none held, said: %v", held)
	}
	p, err := a.BIOSPassword(ctx, false)
	if err != nil || p.Current != nil || p.Pending == nil || !p.PendingHeld || !p.Pending.Valid() {
		t.Fatalf("the first: %+v %v", p, err)
	}
	first := *p.Pending
	raw, err := os.ReadFile(filepath.Join(a.Dir, BIOSPasswordFile))
	if err != nil || !bytes.HasPrefix(raw, []byte("sealed:")) || bytes.Contains(raw, []byte(first.Password)) {
		t.Fatalf("kept unsealed: %q %v", raw, err)
	}
	srv.Advance(time.Second) // each run compares first: the same request at the same time is a replay
	if again, err := a.BIOSPassword(ctx, false); err != nil || !same(again.Pending, &first) {
		t.Fatalf("again: %+v %v", again, err)
	}
	if err := a.BIOSPasswordTaken(ctx, "0123456789abcdef0123456789abcdef"); !errors.Is(err, ErrBIOSPasswordUnknown) {
		t.Fatalf("an unknown one: %v", err)
	}
	if err := a.BIOSPasswordTaken(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	if p := kept(t, a); p.Pending != nil || p.Current == nil || p.Current.ID != first.ID || !p.Current.Taken.Equal(srv.Now().Truncate(time.Microsecond)) {
		t.Fatalf("taken: %+v", p)
	}
	if held := polled(t, srv, a); held == nil || *held != first.ID {
		t.Fatalf("the server's: %v", held)
	}
	// Taken again: nothing; asked without a new one: the current one only
	if err := a.BIOSPasswordTaken(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	if p, err := a.BIOSPassword(ctx, false); err != nil || p.Pending != nil || p.Current.ID != first.ID {
		t.Fatalf("no new one: %+v %v", p, err)
	}
	// A new one, the server not reached: kept, the same one sent at the next run
	a.Client.HTTP.Transport = offline{}
	if _, err := a.BIOSPassword(ctx, true); !errors.Is(err, ErrBIOSPasswordPending) {
		t.Fatalf("not sent: %v", err)
	}
	unsent := kept(t, a).Pending
	if unsent == nil || kept(t, a).PendingHeld {
		t.Fatalf("not kept: %+v", kept(t, a))
	}
	a.Client.HTTP.Transport = srv.Client.Transport
	srv.Advance(time.Second) // each run compares first: the same request at the same time is a replay
	if p, err := a.BIOSPassword(ctx, true); err != nil || !same(p.Pending, unsent) || !p.PendingHeld || p.Current.ID != first.ID {
		t.Fatalf("sent at the next run: %+v %v", p, err)
	}
	// The BIOS took it, the server not told: kept, given by the service at its next round
	srv.Advance(time.Minute)
	a.Client.HTTP.Transport = offline{}
	if err := a.BIOSPasswordTaken(ctx, unsent.ID); err == nil {
		t.Fatal("told the server without a network")
	}
	a.Client.HTTP.Transport = srv.Client.Transport
	if held := polled(t, srv, a); *held != first.ID {
		t.Fatalf("the server's still: %v", *held)
	}
	a.shipBIOSPassword(ctx)
	if held := polled(t, srv, a); *held != unsent.ID {
		t.Fatalf("given by the service: %v", *held)
	}
}

// The service's rounds: a disk restored from a backup (the agent's older than the server's) takes the server's; a
// server restored (the agent's newer) gives the agent's; a computer enrolled again, holding none, asks and takes the
// record's current and pending one; at most every BIOSPasswordEvery; nothing while the poll doesn't say.
func TestBIOSPasswordRounds(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	co := newCompany(t, srv, "Acme")
	a, b := biosAgent(t, co), biosAgent(t, co) // b enrolled now: an enrollment's proof is of the server's now
	posts := &counting{next: srv.Client.Transport, end: "/bios-password"}
	if _, err := a.BIOSPassword(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := a.BIOSPasswordTaken(ctx, kept(t, a).Pending.ID); err != nil {
		t.Fatal(err)
	}
	made := func(hours time.Duration) agentproto.BIOSPassword {
		t.Helper()
		p, err := agentproto.NewBIOSPassword()
		if err != nil {
			t.Fatal(err)
		}
		p.Taken = srv.Now().Add(hours * time.Hour).UTC().Truncate(time.Microsecond)
		return p
	}
	// The BIOS took a newer one, which the server holds; then the disk restored: the agent holds the older one
	srv.Advance(time.Hour)
	newer := made(0)
	if ans, err := a.Client.SendBIOSPassword(ctx, agentproto.BIOSPasswordSend{Current: &newer}); err != nil || ans.Current != newer.ID {
		t.Fatalf("the newer: %+v %v", ans, err)
	}
	polled(t, srv, a)
	a.shipBIOSPassword(ctx)
	if p := kept(t, a); !same(p.Current, &newer) {
		t.Fatalf("the server's taken: %+v", p)
	}
	// The server restored from a backup: it holds an older one than the agent: the agent's given
	srv.Advance(BIOSPasswordEvery)
	newest := made(0)
	if err := a.writeBIOSPasswords(BIOSPasswords{Current: &newest}); err != nil {
		t.Fatal(err)
	}
	if held := polled(t, srv, a); *held != newer.ID {
		t.Fatalf("the server's: %v", *held)
	}
	a.shipBIOSPassword(ctx)
	if held := polled(t, srv, a); *held != newest.ID || !same(kept(t, a).Current, &newest) {
		t.Fatalf("the agent's given: %v", *held)
	}
	// Not said (a server before v1.4, or a computer marked lost): nothing
	a.Client.HTTP.Transport = posts
	if err := a.writeBIOSPasswords(BIOSPasswords{Current: &newer}); err != nil {
		t.Fatal(err)
	}
	a.noteBIOSPassword(nil)
	a.biosAt = time.Time{}
	a.shipBIOSPassword(ctx)
	if posts.count() != 0 {
		t.Fatal("given, not said")
	}
	// A computer enrolled again holding none: asks, takes the record's current and pending one (sent here by the
	// computer as before, its file then lost)
	cur, pend := made(0), made(0)
	for _, in := range []agentproto.BIOSPasswordSend{{Pending: &cur}, {Current: &cur}, {Pending: &pend}} {
		if _, err := b.Client.SendBIOSPassword(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if held := polled(t, srv, b); *held != cur.ID {
		t.Fatalf("b's: %v", *held)
	}
	b.shipBIOSPassword(ctx)
	if p := kept(t, b); !same(p.Current, &cur) || p.Pending == nil || p.Pending.ID != pend.ID || p.Pending.Password != pend.Password ||
		!p.PendingHeld {
		t.Fatalf("given: %+v", p)
	}
	// At most every BIOSPasswordEvery: the server's changed again, the agent waits
	srv.Advance(time.Minute)
	other := made(0)
	if _, err := b.Client.SendBIOSPassword(ctx, agentproto.BIOSPasswordSend{Current: &other}); err != nil {
		t.Fatal(err)
	}
	b.Client.HTTP.Transport = posts
	polled(t, srv, b)
	b.shipBIOSPassword(ctx)
	if posts.count() != 0 {
		t.Fatal("given again within BIOSPasswordEvery")
	}
	srv.Advance(BIOSPasswordEvery)
	b.shipBIOSPassword(ctx)
	if p := kept(t, b); posts.count() != 1 || !same(p.Current, &other) {
		t.Fatalf("after BIOSPasswordEvery: %d %+v", posts.count(), p)
	}
}

// The BIOS took the pending one while the server holds a current one taken later by its clock (the computer's clock
// behind, the server's pending one another): the command, which the item tells just then, tells it as newer than the
// server's. Told by the service (the command couldn't reach the server, or the agent's disk restored from a copy made
// before it was told: which one the BIOS has isn't known), the server's current one stays, the agent's earlier, never
// set again; the server holding a pending one (maybe the BIOS's), that one's kept pending, else the command makes a
// new one; the item's next run trying them all.
func TestBIOSPasswordTakenBehind(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	a := biosAgent(t, newCompany(t, srv, "Acme"))
	a.Clock = func() time.Time { return srv.Now().Add(-time.Hour) } // its clock behind
	mk := func() agentproto.BIOSPassword {
		t.Helper()
		p, err := agentproto.NewBIOSPassword()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, by := range []string{"command", "service, the server's pending one", "service, none pending"} {
		p, err := a.BIOSPassword(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		mine, other, newer := *p.Pending, mk(), mk()
		newer.Taken = srv.Now().UTC().Truncate(time.Microsecond)
		sends := []agentproto.BIOSPasswordSend{{Pending: &other}, {Current: &newer}}
		if by == "service, none pending" {
			sends[0].Pending = &newer
		}
		for _, in := range sends {
			srv.Advance(time.Second)
			if _, err := a.Client.SendBIOSPassword(ctx, in); err != nil {
				t.Fatal(err)
			}
		}
		srv.Advance(time.Minute)
		if by == "command" {
			if err := a.BIOSPasswordTaken(ctx, mine.ID); err != nil {
				t.Fatal(err)
			}
			if held, p := polled(t, srv, a), kept(t, a); *held != mine.ID || p.Current == nil || p.Current.ID != mine.ID ||
				p.Current.Password != mine.Password || p.CurrentUntold || !p.Current.Taken.After(newer.Taken) {
				t.Fatalf("by the command: the server's %v, kept %+v", *held, p)
			}
			continue
		}
		a.Client.HTTP.Transport = offline{}
		if err := a.BIOSPasswordTaken(ctx, mine.ID); !errors.Is(err, ErrBIOSPasswordUntold) {
			t.Fatalf("not told: %v", err)
		}
		if p := kept(t, a); p.Current == nil || p.Current.ID != mine.ID || !p.CurrentUntold {
			t.Fatalf("kept untold: %+v", p)
		}
		a.Client.HTTP.Transport = srv.Client.Transport
		polled(t, srv, a)
		a.biosAt = time.Time{}
		a.shipBIOSPassword(ctx)
		held, p := polled(t, srv, a), kept(t, a)
		if *held != newer.ID || !same(p.Current, &newer) || p.CurrentUntold || len(p.Earlier) != 1 || p.Earlier[0].ID != mine.ID ||
			p.Earlier[0].Password != mine.Password {
			t.Fatalf("by the %s: the server's %v, kept %+v", by, *held, p)
		}
		if none := by == "service, none pending"; none && p.Pending != nil || !none && (!same(p.Pending, &other) || !p.PendingHeld) {
			t.Fatalf("by the %s: kept %+v", by, p)
		}
		// The item's next run: all of them, the one the BIOS opens with found, the pending one set (the server's, or
		// a new one: never the agent's again)
		q, err := a.BIOSPassword(ctx, false)
		if err != nil || !same(q.Current, &newer) || q.Pending == nil || !q.PendingHeld || q.Pending.ID == mine.ID || len(q.Earlier) != 1 ||
			p.Pending != nil && q.Pending.ID != other.ID {
			t.Fatalf("all: %+v %v", q, err)
		}
		next := *q.Pending
		srv.Advance(time.Second)
		if err := a.BIOSPasswordTaken(ctx, next.ID); err != nil {
			t.Fatal(err)
		}
		if held, p := polled(t, srv, a), kept(t, a); *held != next.ID || len(p.Earlier) != 0 {
			t.Fatalf("taken after all: %v %+v", *held, p)
		}
	}
}

// One the BIOS took that the server wasn't told of: the command makes no new one before telling it (one sent would
// take the place of the server's pending one, this one), and the service tells it also on a computer marked lost,
// the server taking its own pending one.
func TestBIOSPasswordUntold(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	a := biosAgent(t, newCompany(t, srv, "Acme"))
	// The server's current one newer than the agent's clock (behind): only its own pending one takes its place
	a.Clock = func() time.Time { return srv.Now().Add(-time.Hour) }
	newer, err := agentproto.NewBIOSPassword()
	if err != nil {
		t.Fatal(err)
	}
	newer.Taken = srv.Now().UTC().Truncate(time.Microsecond)
	for _, in := range []agentproto.BIOSPasswordSend{{Pending: &newer}, {Current: &newer}} {
		srv.Advance(time.Second)
		if _, err := a.Client.SendBIOSPassword(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.BIOSPassword(ctx, false); err != nil {
		t.Fatal(err)
	}
	take := func() agentproto.BIOSPassword {
		t.Helper()
		srv.Advance(time.Second)
		p, err := a.BIOSPassword(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		a.Client.HTTP.Transport = offline{}
		if err := a.BIOSPasswordTaken(ctx, p.Pending.ID); !errors.Is(err, ErrBIOSPasswordUntold) {
			t.Fatalf("not told: %v", err)
		}
		return *p.Pending
	}
	mine := take()
	if _, err := a.BIOSPassword(ctx, true); !errors.Is(err, ErrBIOSPasswordPending) {
		t.Fatalf("new, not told: %v", err)
	}
	if p, err := a.BIOSPassword(ctx, false); err != nil || p.Current == nil || p.Current.ID != mine.ID || p.Pending != nil {
		t.Fatalf("not told: %+v %v", p, err)
	}
	a.Client.HTTP.Transport = srv.Client.Transport
	srv.Advance(time.Second)
	if p, err := a.BIOSPassword(ctx, true); err != nil || p.Current.ID != mine.ID || p.Pending == nil || !p.PendingHeld ||
		kept(t, a).CurrentUntold {
		t.Fatalf("new, told first: %+v %v", p, err)
	}
	if held := polled(t, srv, a); *held != mine.ID {
		t.Fatalf("told first: %v", *held)
	}
	// Marked lost: the poll doesn't say the server's; the service tells it all the same
	mine = take()
	a.Client.HTTP.Transport = srv.Client.Transport
	srv.SetLost(a.Identity.Computer, "wipe")
	if held := polled(t, srv, a); held != nil {
		t.Fatalf("said for a computer marked lost: %v", *held)
	}
	a.biosAt = time.Time{}
	a.shipBIOSPassword(ctx)
	if kept(t, a).CurrentUntold {
		t.Fatal("lost: not told")
	}
	srv.SetLost(a.Identity.Computer, "")
	if held := polled(t, srv, a); *held != mine.ID {
		t.Fatalf("lost: the server's %v", *held)
	}
	// Earlier ones and none pending: a new one made, which the item sets from the one the BIOS opens with
	earlier, err := agentproto.NewBIOSPassword()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.writeBIOSPasswords(BIOSPasswords{Current: kept(t, a).Current, Earlier: []agentproto.BIOSPassword{earlier}}); err != nil {
		t.Fatal(err)
	}
	srv.Advance(time.Second)
	if p, err := a.BIOSPassword(ctx, false); err != nil || p.Pending == nil || !p.PendingHeld || len(p.Earlier) != 1 {
		t.Fatalf("earlier, none pending: %+v %v", p, err)
	}
}

// The command on a computer enrolled again takes the record's current and pending one, making none; on a computer
// marked lost it exits 75: nothing given, a new one not taken.
func TestBIOSPasswordGivenOrLost(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	co := newCompany(t, srv, "Acme")
	a, b := biosAgent(t, co), biosAgent(t, co)
	cur, err := agentproto.NewBIOSPassword()
	if err != nil {
		t.Fatal(err)
	}
	pend, err := agentproto.NewBIOSPassword()
	if err != nil {
		t.Fatal(err)
	}
	cur.Taken = srv.Now().UTC().Truncate(time.Microsecond)
	for _, in := range []agentproto.BIOSPasswordSend{{Pending: &cur}, {Current: &cur}, {Pending: &pend}} {
		srv.Advance(time.Second)
		if _, err := a.Client.SendBIOSPassword(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	p, err := a.BIOSPassword(ctx, false)
	if err != nil || !same(p.Current, &cur) || p.Pending == nil || p.Pending.ID != pend.ID || !p.PendingHeld {
		t.Fatalf("given: %+v %v", p, err)
	}
	// Marked lost: the record's not given, a new one not taken
	if err := os.Remove(filepath.Join(a.Dir, BIOSPasswordFile)); err != nil {
		t.Fatal(err)
	}
	srv.SetLost(a.Identity.Computer, "lock")
	srv.Advance(time.Second) // not the ask before, again at the same time: a replay
	if _, err := a.BIOSPassword(ctx, false); !errors.Is(err, ErrBIOSPasswordPending) {
		t.Fatalf("lost, held: %v", err)
	}
	if p := kept(t, a); p.Current != nil || p.Pending != nil {
		t.Fatalf("lost, held: a new one made: %+v", p)
	}
	srv.SetLost(b.Identity.Computer, "wipe")
	if _, err := b.BIOSPassword(ctx, false); !errors.Is(err, ErrBIOSPasswordPending) {
		t.Fatalf("lost, none held: %v", err)
	}
	if p := kept(t, b); p.Pending == nil || p.PendingHeld {
		t.Fatalf("lost, kept: %+v", p)
	}
}

// The record's current one given to an agent that held none (a computer enrolled again, part 33c-4), by the command
// or the service, is changed: a pending one made beside it, until the BIOS takes one. Held prints what is kept, nothing
// made nor sent; a problem is told the server, or refused when not one of the item's.
func TestBIOSPasswordGivenChanged(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	co := newCompany(t, srv, "Acme")
	a := biosAgent(t, co)
	cur, err := agentproto.NewBIOSPassword()
	if err != nil {
		t.Fatal(err)
	}
	cur.Taken = srv.Now().UTC().Truncate(time.Microsecond)
	for _, in := range []agentproto.BIOSPasswordSend{{Pending: &cur}, {Current: &cur}} {
		srv.Advance(time.Second)
		if _, err := a.Client.SendBIOSPassword(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	gone := func() {
		t.Helper()
		if err := os.Remove(filepath.Join(a.Dir, BIOSPasswordFile)); err != nil {
			t.Fatal(err)
		}
	}
	// The command asks (none kept): its own given back (a disk restored from a copy made before it kept one), nothing
	// changed; another computer's (a computer enrolled again, given its record), given, then changed
	srv.Advance(time.Second)
	if p, err := a.BIOSPassword(ctx, false); err != nil || !same(p.Current, &cur) || p.Pending != nil || p.CurrentGiven {
		t.Fatalf("its own given back: %+v %v", p, err)
	}
	gone()
	srv.SetBIOSPasswordBy(a.Identity.Computer, "another")
	srv.Advance(time.Second)
	p, err := a.BIOSPassword(ctx, false)
	if err != nil || !same(p.Current, &cur) || p.Pending == nil || !p.PendingHeld || !p.CurrentGiven {
		t.Fatalf("given, changed: %+v %v", p, err)
	}
	// Held: kept as it is, nothing sent (offline), the pending and earlier ones by their ids only
	a.Client.HTTP.Transport = offline{}
	if h, err := a.BIOSPasswordHeld(); err != nil || !same(h.Current, &cur) || h.Pending == nil || h.Pending.ID != p.Pending.ID {
		t.Fatalf("held: %+v %v", h, err)
	}
	k := kept(t, a)
	k.Earlier = []agentproto.BIOSPassword{cur}
	if err := a.writeBIOSPasswords(k); err != nil {
		t.Fatal(err)
	}
	h, err := a.BIOSPasswordHeld()
	if err != nil {
		t.Fatal(err)
	}
	if b, err := json.Marshal(h); err != nil || strings.Count(string(b), `"password"`) != 1 || len(h.Earlier) != 1 ||
		strings.Contains(string(b), p.Pending.Password) {
		t.Fatalf("held's JSON: %s %v", b, err)
	}
	k.Earlier = nil
	if err := a.writeBIOSPasswords(k); err != nil {
		t.Fatal(err)
	}
	a.Client.HTTP.Transport = srv.Client.Transport
	srv.Advance(time.Second)
	if err := a.BIOSPasswordTaken(ctx, p.Pending.ID); err != nil {
		t.Fatal(err)
	}
	srv.Advance(time.Second)
	if q, err := a.BIOSPassword(ctx, false); err != nil || q.Pending != nil || q.Current.ID != p.Pending.ID || q.CurrentGiven {
		t.Fatalf("taken: %+v %v", q, err)
	}
	// The service asks: given; the command then changes it
	now := kept(t, a).Current
	gone()
	srv.SetBIOSPasswordBy(a.Identity.Computer, "another")
	a.biosAt = time.Time{}
	if id := polled(t, srv, a); id == nil || *id != now.ID {
		t.Fatalf("polled: %v", id)
	}
	a.shipBIOSPassword(ctx)
	if k := kept(t, a); !same(k.Current, now) || !k.CurrentGiven || k.Pending != nil {
		t.Fatalf("the service's given: %+v", k)
	}
	srv.Advance(time.Second)
	if q, err := a.BIOSPassword(ctx, false); err != nil || !same(q.Current, now) || q.Pending == nil || !q.PendingHeld {
		t.Fatalf("the service's given, changed: %+v %v", q, err)
	}
	// The record's pending one given too (its outcome not known): no new one until the BIOS took it, then one
	q := kept(t, a).Pending
	gone()
	srv.SetBIOSPasswordBy(a.Identity.Computer, "another")
	srv.Advance(time.Second)
	if g, err := a.BIOSPassword(ctx, false); err != nil || !same(g.Current, now) || !same(g.Pending, q) || !g.CurrentGiven || !g.PendingGiven {
		t.Fatalf("given both: %+v %v", g, err)
	}
	srv.Advance(time.Second)
	if err := a.BIOSPasswordTaken(ctx, q.ID); err != nil {
		t.Fatal(err)
	}
	srv.Advance(time.Second)
	if g, err := a.BIOSPassword(ctx, false); err != nil || g.Current.ID != q.ID || g.Pending == nil || !g.CurrentGiven || g.PendingGiven {
		t.Fatalf("the given pending one taken, changed: %+v %v", g, err)
	}
	// A disk restored with only a pending one the BIOS took since (the server's current one now) or one older than
	// the server's current one: nothing changed, nothing set again
	srv.Advance(time.Second)
	g := kept(t, a).Pending
	if err := a.BIOSPasswordTaken(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	restored := func(p *agentproto.BIOSPassword) {
		t.Helper()
		q := *p
		q.Taken = time.Time{}
		if err := a.writeBIOSPasswords(BIOSPasswords{Pending: &q, PendingHeld: true}); err != nil {
			t.Fatal(err)
		}
		a.biosAt = time.Time{}
		polled(t, srv, a)
		a.shipBIOSPassword(ctx)
		k := kept(t, a)
		if k.Current == nil || k.Current.ID != g.ID || k.Pending != nil || k.CurrentGiven || k.PendingGiven {
			t.Fatalf("restored: %+v", k)
		}
		srv.Advance(time.Second)
		if r, err := a.BIOSPassword(ctx, false); err != nil || r.Pending != nil {
			t.Fatalf("restored, changed: %+v %v", r, err)
		}
	}
	restored(g)
	restored(q)
	// Restored with an older current one and its pending one (held or not, the earlier ones too): the server's newer,
	// given; nothing of it set again, nothing changed; the service first or the command
	for _, k := range []BIOSPasswords{{Current: now, Pending: q, PendingHeld: true, Earlier: []agentproto.BIOSPassword{*q}},
		{Current: now, Pending: q}, {Pending: q}} {
		for _, service := range []bool{true, false} {
			if err := a.writeBIOSPasswords(k); err != nil {
				t.Fatal(err)
			}
			srv.Advance(time.Second)
			r, err := kept(t, a), error(nil)
			if service {
				a.biosAt = time.Time{}
				polled(t, srv, a)
				a.shipBIOSPassword(ctx)
				r = kept(t, a)
			} else {
				r, err = a.BIOSPassword(ctx, false)
			}
			if err != nil || r.Current == nil || r.Current.ID != g.ID || r.Pending != nil || len(r.Earlier) != 0 || r.CurrentGiven {
				t.Fatalf("restored %+v (the service: %v): %+v %v", k, service, r, err)
			}
			srv.Advance(time.Second)
			if ans, err := a.Client.SendBIOSPassword(ctx, agentproto.BIOSPasswordSend{Current: r.Current}); err != nil || ans.Pending != "" {
				t.Fatalf("restored %+v (the service: %v): the server's %+v %v", k, service, ans, err)
			}
			srv.Advance(time.Second)
			if r, err := a.BIOSPassword(ctx, false); err != nil || r.Pending != nil {
				t.Fatalf("restored %+v, changed: %+v %v", k, r, err)
			}
		}
	}
	// Restored from a copy made before the BIOS's taking was told (or the clock behind): the server's newer one
	// current, that one earlier, tried last, never set again; a new one set
	old := *q
	old.Taken = now.Taken
	if err := a.writeBIOSPasswords(BIOSPasswords{Current: &old, CurrentUntold: true}); err != nil {
		t.Fatal(err)
	}
	srv.Advance(time.Second)
	a.biosAt = time.Time{}
	a.shipBIOSPassword(ctx)
	if k := kept(t, a); k.Current == nil || k.Current.ID != g.ID || k.Pending != nil || len(k.Earlier) != 1 || k.Earlier[0].ID != q.ID ||
		k.CurrentUntold {
		t.Fatalf("untold, restored: %+v", k)
	}
	srv.Advance(time.Second)
	if r, err := a.BIOSPassword(ctx, false); err != nil || r.Pending == nil || r.Pending.ID == q.ID || !r.PendingHeld {
		t.Fatalf("untold, restored: a new one: %+v %v", r, err)
	}
	// A problem told; another word refused
	srv.Advance(time.Second)
	if err := a.BIOSPasswordProblem(ctx, "lenovo-first"); err != nil {
		t.Fatal(err)
	}
	if err := a.BIOSPasswordProblem(ctx, "other"); err == nil {
		t.Fatal("a problem not the item's told")
	}
}

// A computer enrolled again whose agent made its own pending one before an administrator gave it its record, the
// record holding only another computer's pending one (maybe the BIOS's: set, its taking never told): the command
// learns it (its own kept earlier), the item sets it, then changes it (part 33c-4).
func TestBIOSPasswordOthersPending(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	a := biosAgent(t, newCompany(t, srv, "Acme"))
	theirs, err := agentproto.NewBIOSPassword()
	if err != nil {
		t.Fatal(err)
	}
	srv.Advance(time.Second)
	if _, err := a.Client.SendBIOSPassword(ctx, agentproto.BIOSPasswordSend{Pending: &theirs}); err != nil {
		t.Fatal(err)
	}
	srv.SetBIOSPasswordBy(a.Identity.Computer, "another")
	mine, err := agentproto.NewBIOSPassword()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.writeBIOSPasswords(BIOSPasswords{Pending: &mine, PendingHeld: true}); err != nil {
		t.Fatal(err)
	}
	// The service compares the current ones only: both none, nothing asked
	polled(t, srv, a)
	a.biosAt = time.Time{}
	a.shipBIOSPassword(ctx)
	if k := kept(t, a); !same(k.Pending, &mine) {
		t.Fatalf("the service: %+v", k)
	}
	srv.Advance(time.Second)
	p, err := a.BIOSPassword(ctx, false)
	if err != nil || p.Current != nil || !same(p.Pending, &theirs) || !p.PendingHeld || !p.PendingGiven || len(p.Earlier) != 1 ||
		p.Earlier[0].ID != mine.ID {
		t.Fatalf("the command: %+v %v", p, err)
	}
	srv.Advance(time.Second)
	if err := a.BIOSPasswordTaken(ctx, theirs.ID); err != nil {
		t.Fatal(err)
	}
	if k := kept(t, a); !k.CurrentGiven || k.Earlier != nil {
		t.Fatalf("taken: %+v", k)
	}
	srv.Advance(time.Second)
	if q, err := a.BIOSPassword(ctx, false); err != nil || q.Current.ID != theirs.ID || q.Pending == nil || !q.PendingHeld {
		t.Fatalf("changed: %+v %v", q, err)
	}
	// Offline, holding what the server holds: given all the same; holding a pending one it couldn't send: 75
	a.Client.HTTP.Transport = offline{}
	if q, err := a.BIOSPassword(ctx, false); err != nil || q.Pending == nil {
		t.Fatalf("offline: %+v %v", q, err)
	}
	k := kept(t, a)
	k.PendingHeld = false
	if err := a.writeBIOSPasswords(k); err != nil {
		t.Fatal(err)
	}
	if _, err := a.BIOSPassword(ctx, false); !errors.Is(err, ErrBIOSPasswordPending) {
		t.Fatalf("offline, not sent: %v", err)
	}
}

// What the server gives takes the agent's place; a pending one the server no longer holds is sent again.
func TestTakeGiven(t *testing.T) {
	mk := func() agentproto.BIOSPassword {
		p, err := agentproto.NewBIOSPassword()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	c, q, g, gp := mk(), mk(), mk(), mk()
	p := BIOSPasswords{Current: &c, Pending: &q, PendingHeld: true, CurrentUntold: true}
	if !takeGiven(&p, agentproto.BIOSPasswordAnswer{Current: c.ID}) || p.PendingHeld || !same(p.Current, &c) || !same(p.Pending, &q) {
		t.Fatalf("the server's pending not its own: %+v", p)
	}
	ans := agentproto.BIOSPasswordAnswer{Current: g.ID, Pending: gp.ID, Given: &g, GivenPending: &gp}
	if !takeGiven(&p, ans) || !same(p.Current, &g) || !same(p.Pending, &gp) || !p.PendingHeld || p.CurrentUntold {
		t.Fatalf("given: %+v", p)
	}
	if takeGiven(&p, agentproto.BIOSPasswordAnswer{Current: g.ID, Pending: gp.ID}) {
		t.Fatal("changed by nothing new")
	}
	// Another computer's (a computer enrolled again): marked given; its own pending one the server held, earlier
	p = BIOSPasswords{Current: &c, Pending: &q, PendingHeld: true}
	ans.GivenOther, ans.GivenPendingOther = true, true
	if !takeGiven(&p, ans) || !p.CurrentGiven || !p.PendingGiven || len(p.Earlier) != 1 || p.Earlier[0].ID != q.ID ||
		!p.Earlier[0].Taken.IsZero() {
		t.Fatalf("given another's: %+v", p)
	}
	// Its own pending one the server took as the current one, a new pending one given: not earlier too
	p = BIOSPasswords{Current: &c, Pending: &q, PendingHeld: true}
	qq := q
	qq.Taken = time.Now().UTC()
	if !takeGiven(&p, agentproto.BIOSPasswordAnswer{Current: q.ID, Pending: gp.ID, Given: &qq, GivenPending: &gp}) ||
		p.Current.ID != q.ID || !same(p.Pending, &gp) || len(p.Earlier) != 0 {
		t.Fatalf("its pending one current: %+v", p)
	}
	// Its own pending one earlier already: kept once
	p = BIOSPasswords{Current: &c, Pending: &q, PendingHeld: true, Earlier: []agentproto.BIOSPassword{q}}
	if !takeGiven(&p, ans) || len(p.Earlier) != 1 || p.Earlier[0].ID != q.ID {
		t.Fatalf("earlier already: %+v", p)
	}
	// The server's current one given with no pending one: newer than all the agent held, nothing of it kept
	p = BIOSPasswords{Current: &c, Pending: &q, PendingHeld: true, Earlier: []agentproto.BIOSPassword{gp}}
	if !takeGiven(&p, agentproto.BIOSPasswordAnswer{Current: g.ID, Given: &g}) || !same(p.Current, &g) || p.Pending != nil ||
		p.Earlier != nil || p.CurrentGiven {
		t.Fatalf("given a newer one: %+v", p)
	}
}
