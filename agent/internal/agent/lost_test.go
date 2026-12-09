package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
)

// fakeLost is a system drive's BitLocker in memory: the steps called, in order.
type fakeLost struct {
	vol                                                     LostVolume
	calls                                                   []string
	n                                                       int
	failForce, failVolume, failWipe, failReagent, failNever error
}

func protectorID(n int) string { return fmt.Sprintf("{00000000-0000-0000-0000-%012X}", n) }

func (f *fakeLost) call(s string) { f.calls = append(f.calls, s) }
func (f *fakeLost) Volume(context.Context) (LostVolume, error) {
	f.call("volume")
	if f.failVolume != nil {
		return LostVolume{}, f.failVolume
	}
	return LostVolume{Home: f.vol.Home, Protection: f.vol.Protection, RecoveryPasswords: slices.Clone(f.vol.RecoveryPasswords)}, nil
}
func (f *fakeLost) Resume(context.Context) error {
	f.call("resume")
	f.vol.Protection = "on"
	return nil
}
func (f *fakeLost) AddRecoveryPassword(context.Context) (string, error) {
	f.n++
	id := protectorID(100 + f.n)
	f.call("add " + id)
	f.vol.RecoveryPasswords = append(f.vol.RecoveryPasswords, id)
	return id, nil
}
func (f *fakeLost) RemoveProtectors(_ context.Context, keep []string) error {
	f.call("remove " + strings.Join(keep, ","))
	f.vol.RecoveryPasswords = slices.Clone(keep)
	return nil
}
func (f *fakeLost) ForceRecovery(_ context.Context, message string) error {
	f.call("force " + message)
	return f.failForce
}
func (f *fakeLost) Restart(context.Context) error  { f.call("restart"); return nil }
func (f *fakeLost) Shutdown(context.Context) error { f.call("shutdown"); return nil }
func (f *fakeLost) Unlock(context.Context) error   { f.call("unlock"); return nil }
func (f *fakeLost) ClearForWipe(context.Context) error {
	f.call("clear")
	f.vol.RecoveryPasswords = nil
	return nil
}
func (f *fakeLost) EnableRecovery(context.Context) error { f.call("recovery"); return f.failReagent }
func (f *fakeLost) Wipe(context.Context) error           { f.call("wipe"); return f.failWipe }
func (f *fakeLost) LockNeverSent(context.Context) error  { f.call("never"); return f.failNever }

// readKeys reads the fake drive's recovery passwords as the agent gives them.
func (f *fakeLost) readKeys(context.Context) ([]agentproto.BitLockerKey, []string, error) {
	var out []agentproto.BitLockerKey
	for i, id := range f.vol.RecoveryPasswords {
		out = append(out, agentproto.BitLockerKey{Drive: "C:", Protector: id,
			Password: fmt.Sprintf("%06d-000022-000033-000044-000055-000066-000077-000088", 11*(i+1))})
	}
	return out, []string{}, nil
}

// A lost computer's lock, built in (v1.2, requirement 30): the order of its steps; started again without a found, the
// recovery forced again; the found undoing it and changing the key shown; suspended BitLocker resumed first; the
// server not taking the new key; Windows Home shut down; a failed step reported and tried again; a wipe not yet.
func TestLostLock(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	old := protectorID(1)
	f := &fakeLost{vol: LostVolume{Protection: "on", RecoveryPasswords: []string{old}}}
	setUp := func(x *Agent) {
		x.Lost, x.ActOnMark, x.ReadBitLocker = f, x.ActLost, f.readKeys
	}
	setUp(a)
	t0 := srv.Now().Truncate(time.Second)
	act := func(x *Agent) {
		t.Helper()
		if _, err := x.Step(ctx); err != nil {
			t.Fatal(err)
		}
		x.actOnMark(ctx)
	}
	steps := func(want ...string) {
		t.Helper()
		if !slices.Equal(f.calls, want) {
			t.Fatalf("the steps: %q, not %q", f.calls, want)
		}
		f.calls = nil
	}
	reported := func(want string) {
		t.Helper()
		if s := srv.MarkStep(acme.admin, acme.id, pc); s == nil || s.Step != want {
			t.Fatalf("the step reported: %+v, not %s", s, want)
		}
	}

	// The lock: a new key, the server holding it, the others removed, the recovery forced with the message
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkLock, pc, t0)); err != nil {
		t.Fatal(err)
	}
	act(a)
	newKey := protectorID(101)
	steps("volume", "add "+newKey, "remove "+newKey, "force Lost laptop of ACME: call +48 600 100 200", "restart")
	reported("locked")
	var done lostDone
	if err := read(a.Dir, LostFile, &done); err != nil || done.Action != "lock" || !slices.Equal(done.Keys, []string{newKey}) {
		t.Fatalf("lost.json: %+v %v", done, err)
	}
	// Started again (the key typed, no found): the recovery forced again, no new key
	b, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	b.Client.HTTP.Transport = srv.Client.Transport
	setUp(b)
	act(b)
	steps("volume", "force Lost laptop of ACME: call +48 600 100 200", "restart")
	reported("relocked")

	// Found: the TPM back, the key shown changed
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeFound, "", pc, t0.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	act(b)
	steps("unlock", "add "+protectorID(102), "remove "+protectorID(102))
	reported("found")
	// The server holds the new key only: the one shown gone at once
	if keys := srv.BitLockerKeys(acme.admin, acme.id, pc); len(keys) != 1 || keys[0].Protector != protectorID(102) {
		t.Fatalf("the keys held after the found: %+v", keys)
	}
	if _, err := os.Stat(filepath.Join(a.Dir, LostFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lost.json after the found: %v", err)
	}

	// Suspended, and the server not answering for the keys: resumed, the key it said it holds kept, the new one removed
	f.vol.Protection = "suspended"
	held := f.vol.RecoveryPasswords[0]
	b.mu.Lock()
	b.bitlockerHeld = []string{held}
	b.mu.Unlock()
	b.ReadBitLocker = func(context.Context) ([]agentproto.BitLockerKey, []string, error) {
		return nil, nil, errors.New("WMI says no")
	}
	f.failForce = errors.New("exit code -1")
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkLock, pc, t0.Add(2*time.Minute))); err != nil {
		t.Fatal(err)
	}
	act(b)
	// The recovery not forced: told, and the computer shut down rather than left in use
	steps("volume", "resume", "volume", "add "+protectorID(103), "remove "+held, "force Lost laptop of ACME: call +48 600 100 200", "shutdown")
	reported("shutdown")
	// Tried again (the next round, or start): its keys done, the recovery forced, told locked (not relocked: not forced before)
	f.failForce = nil
	b.actOnMark(ctx)
	steps("volume", "force Lost laptop of ACME: call +48 600 100 200", "restart")
	reported("locked")

	// Windows Home: shut down, at each start; its found undoes nothing
	f.vol.Home = true
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkLock, pc, t0.Add(3*time.Minute))); err != nil {
		t.Fatal(err)
	}
	act(b)
	steps("volume", "shutdown")
	reported("shutdown")
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeFound, "", pc, t0.Add(4*time.Minute))); err != nil {
		t.Fatal(err)
	}
	act(b)
	steps()
	reported("found")

	// No key the server holds, and no answer: not locked (nobody could open it), shut down until the server takes one
	f.vol.Home = false
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkLock, pc, t0.Add(4*time.Minute+20*time.Second))); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Step(ctx); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.bitlockerHeld = nil // as from a server that holds none of them
	b.mu.Unlock()
	b.actOnMark(ctx)
	steps("volume", "add "+protectorID(104), "shutdown")
	reported("shutdown")
	// Its next start, the server answering: locked with a key it holds
	c, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	c.Client.HTTP.Transport = srv.Client.Transport
	setUp(c)
	act(c)
	steps("volume", "add "+protectorID(105), "remove "+protectorID(105), "force Lost laptop of ACME: call +48 600 100 200", "restart")
	reported("locked")

	// BitLocker can't be read: told, shut down
	f.failVolume = errors.New("the module isn't there")
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkLock, pc, t0.Add(4*time.Minute+40*time.Second))); err != nil {
		t.Fatal(err)
	}
	act(c)
	steps("volume", "shutdown")
	reported("shutdown")
	f.failVolume = nil
}

// The wipe, built in (v1.2, requirement 30): the recovery passwords removed, the recovery environment put back, the
// reset started and waited for; the reset that can't start or doesn't: the drive locked with a key never sent (Pro
// with BitLocker), or the computer shut down at each start (Windows Home, no BitLocker); a found after a wipe that
// didn't run gives the drive its TPM and a key; no key given the server while a wipe stands.
func TestLostWipe(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	f := &fakeLost{vol: LostVolume{Protection: "on", RecoveryPasswords: []string{protectorID(1)}}}
	a.Lost, a.ActOnMark, a.ReadBitLocker = f, a.ActLost, f.readKeys
	t0 := srv.Now().Truncate(time.Second)
	at := 0
	steps := func(want ...string) {
		t.Helper()
		if !slices.Equal(f.calls, want) {
			t.Fatalf("the steps: %q, not %q", f.calls, want)
		}
		f.calls = nil
	}
	wipe := func(want ...string) {
		t.Helper()
		at++
		if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkWipe, pc, t0.Add(time.Duration(at)*20*time.Second))); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Step(ctx); err != nil {
			t.Fatal(err)
		}
		a.actOnMark(ctx)
		steps(want...)
	}
	reported := func(want string) {
		t.Helper()
		if s := srv.MarkStep(acme.admin, acme.id, pc); s == nil || s.Step != want {
			t.Fatalf("the step reported: %+v, not %s", s, want)
		}
	}
	// Pro with BitLocker: wiped (the wipe doesn't lock first), the reset waited for
	wipe("volume", "clear", "recovery", "wipe")
	reported("wiping")
	var done lostDone
	if err := read(a.Dir, LostFile, &done); err != nil || done.Action != "wipe" || !done.BitLocker || !done.Cleared || done.WipeAt.IsZero() {
		t.Fatalf("lost.json: %+v %v", done, err)
	}
	// No key given the server while it stands
	a.bitlockerAt = time.Time{}
	a.shipBitLocker(ctx)
	if a.bitlockerGiven != nil {
		t.Fatal("keys given while a wipe stands")
	}
	a.actOnMark(ctx) // within WipeWait: nothing more
	steps()
	// Still running past WipeWait (or started again under it): the reset didn't start, the fallback
	done.WipeAt = time.Now().Add(-WipeWait - time.Minute)
	if err := write(a.Dir, LostFile, &done); err != nil {
		t.Fatal(err)
	}
	a.actOnMark(ctx)
	steps("never", "restart")
	reported("wipefallback")
	// The reset that can't start, or the recovery environment that can't come back: the fallback at once
	f.failWipe = errors.New("a general error")
	wipe("volume", "clear", "recovery", "wipe", "never", "restart")
	f.failWipe = nil
	f.failReagent = errors.New("reagentc /enable: exit code 2")
	wipe("volume", "clear", "recovery", "never", "restart")
	f.failReagent = nil
	// The fallback failing too: shut down
	f.failWipe, f.failNever = errors.New("a general error"), errors.New("forcerecovery refused")
	wipe("volume", "clear", "recovery", "wipe", "never", "shutdown")
	reported("shutdown")
	f.failNever = nil
	// BitLocker unreadable: its keys removed as they can be, the reset, the fallback
	f.failVolume = errors.New("the module isn't there")
	wipe("volume", "clear", "recovery", "wipe", "never", "restart")
	f.failVolume = nil
	// Windows Home: its reset fails, shut down at each start; then found: the TPM back and a key
	f.vol.Home = true
	wipe("volume", "clear", "recovery", "wipe", "shutdown")
	reported("shutdown")
	done = lostDone{}
	if err := read(a.Dir, LostFile, &done); err != nil || done.Action != "wipe" || !done.Home || !done.WipeAt.IsZero() {
		t.Fatalf("lost.json after Home's shutdown: %+v %v", done, err)
	}
	f.vol.Home, f.failWipe = false, nil
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeFound, "", pc, t0.Add(time.Duration(at+1)*20*time.Second))); err != nil {
		t.Fatal(err)
	}
	at++
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.actOnMark(ctx)
	steps("unlock", "add "+protectorID(101), "remove "+protectorID(101))
	reported("found")
	// No BitLocker: the reset alone; its found turns nothing on
	f.vol.Protection, f.vol.RecoveryPasswords = "off", nil
	wipe("volume", "recovery", "wipe")
	reported("wiping")
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeFound, "", pc, t0.Add(time.Duration(at+1)*20*time.Second))); err != nil {
		t.Fatal(err)
	}
	at++
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.actOnMark(ctx)
	steps()
	reported("found")
}
