package agent

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The recovery keys through the agent's API (v1.2, requirement 27): a computer's set in place of the one before,
// answered with the ids the server holds; a set not in form refused, nothing of it kept; and each poll of an agent
// of v1.2 says which ids the server holds, so the agent gives its keys again when one is missing.
func TestBitLockerKeysAPI(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	const keyA, keyB = "{52809F70-08C8-47BA-8FAC-8F2AA578A221}", "{EFE69284-D802-4BEB-8E6D-ECB8D08485BE}"
	const pw = "000000-111111-222222-333333-444444-555555-666666-000011"
	poll := func() []string {
		t.Helper()
		n, err := a.Client.Poll(ctx, len(a.Held.Lists), verify.Position{Admins: a.Held.Admins, Serial: a.Held.Serial}, "",
			verify.Position{}, -1, -1, -1, nil, nil, -1)
		if err != nil {
			t.Fatal(err)
		}
		return n.BitLockerHeld
	}
	if held := poll(); held == nil || len(held) != 0 {
		t.Fatalf("none held, said: %#v", held)
	}
	held, err := a.Client.SendBitLockerKeys(ctx, []agentproto.BitLockerKey{{Drive: "D:", Protector: keyB, Password: pw},
		{Drive: "C:", Protector: keyA, Password: pw}}, nil, srv.Now())
	if err != nil || !slices.Equal(held, []string{keyA, keyB}) {
		t.Fatalf("given: %v %v", held, err)
	}
	if held := poll(); !slices.Equal(held, []string{keyA, keyB}) {
		t.Fatalf("polled: %v", held)
	}
	// A set the server won't take: refused (400, so the agent doesn't give it again as it is), the keys as they were
	_, err = a.Client.SendBitLockerKeys(ctx, []agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: "123"}}, nil, srv.Now())
	if err == nil || !strings.Contains(err.Error(), "not a recovery password") || strings.Contains(err.Error(), "123") {
		t.Fatalf("refused: %v", err)
	}
	// A drive it couldn't read keeps its key, over the API too
	held, err = a.Client.SendBitLockerKeys(ctx, []agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: pw}}, []string{"D:"},
		srv.Now().Add(time.Second))
	if err != nil || !slices.Equal(held, []string{keyA, keyB}) {
		t.Fatalf("D: unread: %v %v", held, err)
	}
	// The server lost them (a backup restored): the poll says so
	srv.Advance(2 * time.Second) // a set read later than the one taken last
	if _, err := srv.GiveBitLockerKeys(a.Identity.Computer, nil); err != nil {
		t.Fatal(err)
	}
	if held := poll(); held == nil || len(held) != 0 {
		t.Fatalf("lost, said: %#v", held)
	}
}

// The agent's rounds: the keys given once after it starts, read again every BitLockerEvery and given only when they
// changed or the server lacks one; a set the server refuses not given again until it changes; one that couldn't be
// given, given at the next read.
func TestBitLockerRounds(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Clock, a.Client.Now = srv.Now, srv.Now
	posts := &counting{next: srv.Client.Transport, end: "/bitlocker-keys"}
	a.Client.HTTP.Transport = posts
	const keyA, keyB = "{52809F70-08C8-47BA-8FAC-8F2AA578A221}", "{EFE69284-D802-4BEB-8E6D-ECB8D08485BE}"
	const pw = "000000-111111-222222-333333-444444-555555-666666-000011"
	current, reads := keyA, 0
	a.ReadBitLocker = func(context.Context) ([]agentproto.BitLockerKey, []string, error) {
		reads++
		return []agentproto.BitLockerKey{{Drive: "C:", Protector: current, Password: pw}}, nil, nil
	}
	held := func() []string {
		ids, err := srv.GiveBitLockerKeys(a.Identity.Computer, nil, "C:") // nothing given, C: unread: what it holds
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	step := func(posted, read int, why string) {
		t.Helper()
		a.shipBitLocker(ctx)
		if posts.count() != posted || reads != read {
			t.Fatalf("%s: %d given, %d read (want %d, %d)", why, posts.count(), reads, posted, read)
		}
	}
	step(1, 1, "after the start")
	if ids := held(); !slices.Equal(ids, []string{keyA}) {
		t.Fatalf("held: %v", ids)
	}
	step(1, 1, "again at once: not read")
	srv.Advance(BitLockerEvery + time.Second)
	step(1, 2, "read again, the same: not given")
	current = keyB
	srv.Advance(BitLockerEvery + time.Second)
	step(2, 3, "a new key")
	// The server lost them (a backup restored): its poll says so, and they are given at the next round, at once
	if _, err := srv.GiveBitLockerKeys(a.Identity.Computer, nil); err != nil {
		t.Fatal(err)
	}
	n, err := a.Client.Poll(ctx, len(a.Held.Lists), verify.Position{Admins: a.Held.Admins, Serial: a.Held.Serial}, "",
		verify.Position{}, -1, -1, -1, nil, nil, -1)
	if err != nil {
		t.Fatal(err)
	}
	a.noteBitLockerHeld(n.BitLockerHeld)
	srv.Advance(time.Second) // a request the same as one before, at the same time, would be a replay
	step(3, 4, "the server lacks one")
	if ids := held(); !slices.Equal(ids, []string{keyB}) {
		t.Fatalf("given again: %v", ids)
	}
	// Refused (400): not given again until it changes
	posts.mu.Lock()
	posts.refuse = true
	posts.mu.Unlock()
	current = keyA
	srv.Advance(BitLockerEvery + time.Second)
	step(4, 5, "refused")
	srv.Advance(BitLockerEvery + time.Second)
	step(4, 6, "refused, the same: not given again")
	// Not given (the network): given at the next read
	posts.mu.Lock()
	posts.refuse, posts.fail = false, true
	posts.mu.Unlock()
	current = keyB
	srv.Advance(BitLockerEvery + time.Second)
	step(5, 7, "failed")
	posts.mu.Lock()
	posts.fail = false
	posts.mu.Unlock()
	srv.Advance(BitLockerEvery + time.Second)
	step(6, 8, "given at the next read")
	// A reset's run started (v1.3, requirement 31): none read nor given for ResetKeysFor, then as before
	a.resetAt.Store(a.now().UnixNano())
	current = keyA
	srv.Advance(BitLockerEvery + time.Second)
	step(6, 8, "after a reset's start")
	srv.Advance(ResetKeysFor)
	step(7, 9, "a reset that didn't happen")
	// No reader (not Windows): nothing
	a.ReadBitLocker = nil
	srv.Advance(BitLockerEvery + time.Second)
	step(7, 9, "no reader")
}

// What goes wrong: a read that fails, or a give, is tried again at the next read, not at each round; a set refused
// isn't given again because the poll says the server lacks it; a drive not read keeps its keys on the server.
func TestBitLockerRoundsFailing(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Clock, a.Client.Now = srv.Now, srv.Now
	posts := &counting{next: srv.Client.Transport, end: "/bitlocker-keys"}
	a.Client.HTTP.Transport = posts
	const keyA, keyD = "{52809F70-08C8-47BA-8FAC-8F2AA578A221}", "{EFE69284-D802-4BEB-8E6D-ECB8D08485BE}"
	const pw = "000000-111111-222222-333333-444444-555555-666666-000011"
	var readErr error
	var unread []string
	reads := 0
	a.ReadBitLocker = func(ctx context.Context) ([]agentproto.BitLockerKey, []string, error) {
		reads++
		if _, ok := ctx.Deadline(); !ok {
			t.Error("a read without a time limit")
		}
		return []agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: pw}}, unread, readErr
	}
	step := func(posted, read int, why string) {
		t.Helper()
		a.shipBitLocker(ctx)
		if posts.count() != posted || reads != read {
			t.Fatalf("%s: %d given, %d read (want %d, %d)", why, posts.count(), reads, posted, read)
		}
	}
	readErr = errors.New("WMI broken (the test's)")
	step(0, 1, "a read failing")
	step(0, 1, "not read again at the next round")
	readErr = nil
	posts.mu.Lock()
	posts.fail = true
	posts.mu.Unlock()
	srv.Advance(BitLockerEvery + time.Second)
	step(1, 2, "read, a give failing")
	step(1, 2, "not given again at the next round")
	posts.mu.Lock()
	posts.fail, posts.refuse = false, true
	posts.mu.Unlock()
	srv.Advance(BitLockerEvery + time.Second)
	step(2, 3, "refused")
	n, err := a.Client.Poll(ctx, len(a.Held.Lists), verify.Position{Admins: a.Held.Admins, Serial: a.Held.Serial}, "",
		verify.Position{}, -1, -1, -1, nil, nil, -1)
	if err != nil {
		t.Fatal(err)
	}
	a.noteBitLockerHeld(n.BitLockerHeld) // the server holds none of it: as refused
	step(2, 3, "a refused set the server lacks: not given again")
	posts.mu.Lock()
	posts.refuse = false
	posts.mu.Unlock()
	// D: not read: its key, which the server holds, stays
	if _, err := srv.GiveBitLockerKeys(a.Identity.Computer, []agentproto.BitLockerKey{{Drive: "D:", Protector: keyD, Password: pw}}); err != nil {
		t.Fatal(err)
	}
	unread = []string{"D:"}
	a.bitlockerGiven = nil // as after a restart
	srv.Advance(BitLockerEvery + time.Second)
	step(3, 4, "with D: unread")
	if held, err := srv.GiveBitLockerKeys(a.Identity.Computer, nil, "C:", "D:"); err != nil || !slices.Equal(held, []string{keyA, keyD}) {
		t.Fatalf("held: %v %v", held, err)
	}
}

// A Windows reset (v1.3, requirement 31): the run of the library's reset marks the computer at its start, its keys
// deleted on the server and none taken or asked for at its polls; the agent gives none after it. A computer that
// asks the server again an hour after the run's end wasn't reset: its run failed, its keys taken again.
func TestResetKeys(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Clock, a.Client.Now = srv.Now, srv.Now
	run := &fakeRunner{out: []string{"Windows' reset (remove everything) is called."}}
	a.Runner = run
	pc := a.Identity.Computer
	key := agentproto.BitLockerKey{Drive: "C:", Protector: "{52809F70-08C8-47BA-8FAC-8F2AA578A221}",
		Password: "000000-111111-222222-333333-444444-555555-666666-000011"}
	if _, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{key}); err != nil {
		t.Fatal(err)
	}
	now := srv.Now().Truncate(time.Second)
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pc, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(acme.admin, acme.id, st)
	if _, err := a.Step(ctx); err != nil { // its level told to the server
		t.Fatal(err)
	}
	it, ok := library.Find(ResetItem)
	if !ok {
		t.Fatal("no reset in the library")
	}
	id := strings.Repeat("e5", 16)
	raw, err := verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: now, Company: acme.chainID,
		ID: id, Computers: []string{pc}, Script: srv.File(acme.admin, acme.id, it.Text), RunAs: "system", Secrets: []string{},
		StartAfter: now, Expires: now.Add(24 * time.Hour), Limit: 600, Item: ResetItem})
	if err != nil {
		t.Fatal(err)
	}
	job, err := acme.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv.SubmitJob(acme.admin, acme.id, job)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if r := srv.JobRun(acme.id, id, pc); r.Status != "done" {
		t.Fatalf("the reset's run: %+v", r)
	}
	if a.resetAt.Load() == 0 {
		t.Fatal("the agent didn't note the reset")
	}
	if _, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{key}); !errors.Is(err, servertest.ErrWiped) {
		t.Fatalf("being reset: its keys taken: %v", err)
	}
	poll := func() []string {
		t.Helper()
		n, err := a.Client.Poll(ctx, len(a.Held.Lists), verify.Position{}, "", verify.Position{}, -1, -1, -1, nil, nil, -1)
		if err != nil {
			t.Fatal(err)
		}
		return n.BitLockerHeld
	}
	if held := poll(); held != nil {
		t.Fatalf("being reset: the keys held said: %v", held)
	}
	// An hour after: not reset
	srv.Advance(time.Hour + time.Second)
	if held := poll(); held == nil || len(held) != 0 {
		t.Fatalf("not reset: the keys held: %v", held)
	}
	if r := srv.JobRun(acme.id, id, pc); r.Status != "failed" || !strings.Contains(r.Reason, "wasn't reset") {
		t.Fatalf("the run of a reset that didn't happen: %+v", r)
	}
	if _, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{key}); err != nil {
		t.Fatalf("not reset: its keys refused: %v", err)
	}
	// A reset whose script ends with an error (it didn't start it): the mark off at once, the agent's keys given again
	run.mu.Lock()
	run.code = 1
	run.mu.Unlock()
	id2, at := strings.Repeat("f6", 16), srv.Now().Truncate(time.Second)
	raw, _ = verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: at, Company: acme.chainID, ID: id2,
		Computers: []string{pc}, Script: srv.File(acme.admin, acme.id, it.Text), RunAs: "system", Secrets: []string{},
		StartAfter: at, Expires: at.Add(24 * time.Hour), Limit: 600, Item: ResetItem})
	job2, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitJob(acme.admin, acme.id, job2)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if r := srv.JobRun(acme.id, id2, pc); r.Status != "done" || r.ExitCode == nil || *r.ExitCode != 1 {
		t.Fatalf("a reset that ended with an error: %+v", r)
	}
	if a.resetAt.Load() != 0 {
		t.Fatal("the agent still holds its keys back after a reset that didn't start")
	}
	if _, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{key}); err != nil {
		t.Fatalf("a reset that ended with an error: its keys refused: %v", err)
	}
	// Its start told, the server's answer lost: not run, ended refused, so the mark the start set goes at once
	a.Client.HTTP.Transport = &lostAnswer{next: a.Client.HTTP.Transport, end: "/" + strings.Repeat("a7", 16) + "/start"}
	ran := run.count()
	srv.Advance(time.Second) // the script fetched again: the same request at the same time would be a replay
	id3, at3 := strings.Repeat("a7", 16), srv.Now().Truncate(time.Second)
	raw, _ = verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: at3, Company: acme.chainID, ID: id3,
		Computers: []string{pc}, Script: srv.File(acme.admin, acme.id, it.Text), RunAs: "system", Secrets: []string{},
		StartAfter: at3, Expires: at3.Add(24 * time.Hour), Limit: 600, Item: ResetItem})
	job3, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitJob(acme.admin, acme.id, job3)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if r := srv.JobRun(acme.id, id3, pc); r.Status != "refused" || !strings.Contains(r.Reason, "couldn't be told the reset starts") {
		t.Fatalf("a reset whose start's answer was lost: %+v", r)
	}
	if run.count() != ran || a.resetAt.Load() != 0 {
		t.Fatal("a reset whose start's answer was lost ran")
	}
	if _, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{key}); err != nil {
		t.Fatalf("a reset not run: its keys refused: %v", err)
	}
}

// lostAnswer gives the server the requests whose path ends so, then loses its answer (the network, after the server
// took it).
type lostAnswer struct {
	next http.RoundTripper
	end  string
}

func (l *lostAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(r)
	if err == nil && strings.HasSuffix(r.URL.Path, l.end) {
		resp.Body.Close()
		return nil, errors.New("the answer lost (the test's)")
	}
	return resp, err
}
