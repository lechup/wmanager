package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// mark is a lost or found mark of the computer, signed by the company's administrator at the time given.
func (c *company) mark(t *testing.T, typ, action, computer string, at time.Time) verify.Signed {
	t.Helper()
	m := verify.Mark{Format: verify.Format, Type: typ, SignedAt: at.UTC().Truncate(time.Second), Company: c.chainID,
		Computer: computer, Admins: int64(len(c.lists)), Action: action}
	if typ == verify.TypeLost {
		m.Message = "Lost laptop of ACME: call +48 600 100 200"
	}
	raw, err := verify.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The marks on the server (v1.2, requirement 30): kept from an administrator, the newest by its signing time; refused
// when older, of a computer the company hasn't, or from a person; handed to the computer at its poll when newer than
// the one it holds, and only to an agent that asks.
func TestMarksThroughThePoll(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	poll := func(after *time.Time) *verify.Signed {
		t.Helper()
		n, err := a.Client.Poll(ctx, len(a.Held.Lists), verify.Position{Admins: a.Held.Admins, Serial: a.Held.Serial}, "",
			verify.Position{}, -1, -1, -1, after)
		if err != nil {
			t.Fatal(err)
		}
		return n.Mark
	}
	zero := time.Time{}
	if m := poll(&zero); m != nil {
		t.Fatalf("a mark before any: %v", m)
	}
	t0 := srv.Now()
	lost := acme.mark(t, verify.TypeLost, verify.MarkLock, pc, t0)
	if err := srv.SubmitMark(acme.admin, acme.id, lost); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if m := poll(&zero); m == nil || m.Hash() != lost.Hash() || time.Since(start) > servertest.PollFor/2 {
		t.Fatalf("the lost, at once: %v", m)
	}
	if m := poll(nil); m != nil {
		t.Fatal("a mark to an agent that doesn't ask")
	}
	held := t0.Truncate(time.Second)
	if m := poll(&held); m != nil {
		t.Fatal("the mark held, again")
	}
	// Not after the newest: refused; a found after it: kept, and handed
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeFound, "", pc, t0)); !errors.Is(err, servertest.ErrOlderMark) {
		t.Fatalf("a found signed at the same time: %v", err)
	}
	found := acme.mark(t, verify.TypeFound, "", pc, t0.Add(time.Minute))
	if err := srv.SubmitMark(acme.admin, acme.id, found); err != nil {
		t.Fatal(err)
	}
	if m := poll(&held); m == nil || m.Hash() != found.Hash() {
		t.Fatalf("the found: %v", m)
	}
	// A poll waiting is woken by a new mark
	foundAt := t0.Truncate(time.Second).Add(time.Minute)
	woken := make(chan *verify.Signed, 1)
	go func() {
		n, err := a.Client.Poll(ctx, len(a.Held.Lists), verify.Position{Admins: a.Held.Admins, Serial: a.Held.Serial}, "",
			verify.Position{}, -1, -1, -1, &foundAt)
		if err != nil {
			woken <- nil
			return
		}
		woken <- n.Mark
	}()
	time.Sleep(300 * time.Millisecond)
	wipe := acme.mark(t, verify.TypeLost, verify.MarkWipe, pc, t0.Add(4*time.Minute))
	if err := srv.SubmitMark(acme.admin, acme.id, wipe); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-woken:
		if m == nil || m.Hash() != wipe.Hash() {
			t.Fatalf("the poll woken: %v", m)
		}
	case <-time.After(servertest.PollFor / 2):
		t.Fatal("the waiting poll wasn't woken")
	}
	// Signed an hour ahead of the server's time: refused
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeFound, "", pc, t0.Add(time.Hour))); !errors.Is(err, servertest.ErrMarkAhead) {
		t.Fatalf("signed in an hour: %v", err)
	}
	// A computer the company hasn't; a person of the company
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkWipe, "cd"+pc[2:], t0.Add(2*time.Minute))); !errors.Is(err, servertest.ErrNoComputer) {
		t.Fatalf("another computer: %v", err)
	}
	person := srv.Person("person@acme.example", acme.id, "person")
	if err := srv.SubmitMark(person, acme.id, acme.mark(t, verify.TypeLost, verify.MarkWipe, pc, t0.Add(3*time.Minute))); !errors.Is(err, servertest.ErrNotAdmin) {
		t.Fatalf("a person: %v", err)
	}
	if marks := srv.Marks(acme.admin, acme.id, pc); len(marks) != 3 || marks[0].Action != "wipe" || marks[1].Type != "found" || marks[2].Action != "lock" || marks[2].Message == "" {
		t.Fatalf("the marks: %+v", marks)
	}
}
