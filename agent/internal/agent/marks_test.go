package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"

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
			verify.Position{}, -1, -1, -1, after, nil, -1)
		if err != nil {
			t.Fatal(err)
		}
		return n.Mark
	}
	zero := time.Time{}
	if srv.TakesMarks(pc) {
		t.Fatal("takes marks before it asked")
	}
	if m := poll(&zero); m != nil {
		t.Fatalf("a mark before any: %v", m)
	}
	if !srv.TakesMarks(pc) {
		t.Fatal("an agent asking for marks isn't noted")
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
	if m := poll(nil); m != nil || srv.TakesMarks(pc) {
		t.Fatal("a mark to an agent that doesn't ask, or one put back before v1.2 still noted")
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
			verify.Position{}, -1, -1, -1, &foundAt, nil, -1)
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
	// A computer the company hasn't (its id another's: never this one's, whatever it starts with); a person of the
	// company
	other := "cd" + pc[2:]
	if other == pc {
		other = "dc" + pc[2:]
	}
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkWipe, other, t0.Add(2*time.Minute))); !errors.Is(err, servertest.ErrNoComputer) {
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

// A found taken that the agent stopped before acting on (Windows shutting down as it came, after the lock's
// restart): acted on at the next start, once a poll answered (a newer lost the server holds comes first) or
// MarkStartWait passed; one done (LostFile gone) isn't again.
func TestFoundTakenBeforeAStop(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	var acted []*verify.Mark
	act := func(_ context.Context, m *verify.Mark, _ string) error { acted = append(acted, m); return nil }
	a.ActOnMark = act
	t0 := srv.Now().Truncate(time.Second)
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkLock, pc, t0)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.actOnMark(ctx)
	if err := write(a.Dir, LostFile, &lostDone{Action: "lock", At: t0}); err != nil { // as ActLost keeps it
		t.Fatal(err)
	}
	srv.Advance(time.Minute)
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeFound, "", pc, srv.Now().Truncate(time.Second))); err != nil {
		t.Fatal(err)
	}
	if took, err := a.Step(ctx); err != nil || !took {
		t.Fatalf("the found: %v %v", took, err)
	}
	// Stopped here, before acting on it: at the start, once a poll answered
	load := func() *Agent {
		b, err := Load(a.Dir, a.Client.Key)
		if err != nil {
			t.Fatal(err)
		}
		b.Client.HTTP.Transport = srv.Client.Transport
		b.ActOnMark = act
		return b
	}
	b := load()
	b.actOnMark(ctx)
	if len(acted) != 1 {
		t.Fatalf("acted before a poll: %+v", acted)
	}
	if _, err := b.Step(ctx); err != nil {
		t.Fatal(err)
	}
	b.actOnMark(ctx)
	if len(acted) != 2 || acted[1] == nil || acted[1].Type != verify.TypeFound {
		t.Fatalf("acted: %+v", acted)
	}
	// Done (LostFile gone): not again at the next start
	if err := os.Remove(filepath.Join(a.Dir, LostFile)); err != nil {
		t.Fatal(err)
	}
	c := load()
	c.mu.Lock()
	c.markWait = time.Now().Add(-time.Second)
	c.mu.Unlock()
	c.actOnMark(ctx)
	if len(acted) != 2 {
		t.Fatalf("acted again: %+v", acted)
	}
}

// A computer marked lost is cut off by the server (v1.2, requirement 30): no state's file but the isolation's script,
// no secret's value, no job, no action but isolation, whatever was waiting; its addresses kept; a wipe deletes its
// recovery keys and takes none after it. A found gives it all back, and ends its addresses' log.
func TestLostCutOff(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	now := srv.Now().Truncate(time.Second)
	salt := bytes.Repeat([]byte{1}, 16)
	group := srv.File(acme.admin, acme.id, []byte("# wmanager-secrets: WIFI\nWrite-Output 'office'\n"))
	isolate := srv.File(acme.admin, acme.id, []byte("Enable-WmIsolation\n"))
	restart := srv.File(acme.admin, acme.id, []byte("Restart-Computer\n"))
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pc, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files:   map[string]string{"groups/office/scripts/10-hello.ps1": group, "actions/isolate.ps1": isolate, "actions/restart.ps1": restart},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{"Wifi": verify.SecretHash(acme.chainID, "Wifi", salt, []byte("wifi-pw"))},
		Actions: []verify.Action{{Name: "isolate", Script: "actions/isolate.ps1", Groups: []string{"office"}, RunAs: "system", PerHour: 4, Limit: 900},
			{Name: "restart", Script: "actions/restart.ps1", Groups: []string{"office"}, RunAs: "system", PerHour: 4, Limit: 120}}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitStateSecrets(acme.admin, acme.id, st, []servertest.Secret{{Name: "Wifi", Salt: salt, Value: []byte("wifi-pw")}})
	jobScript := srv.File(acme.admin, acme.id, []byte("Write-Output job\n"))
	jobID := strings.Repeat("1a", 16)
	jraw, _ := verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: now, Company: acme.chainID, ID: jobID,
		Computers: []string{pc}, Script: jobScript, RunAs: "system", Secrets: []string{"Wifi"}, StartAfter: now, Expires: now.Add(24 * time.Hour), Limit: 60})
	js, _ := acme.key.SignStatement(jraw, softkey.Options{})
	srv.SubmitJob(acme.admin, acme.id, js)
	key := agentproto.BitLockerKey{Drive: "C:", Protector: "{52809F70-1111-2222-3333-444455556666}",
		Password: "000011-000022-000033-000044-000055-000066-000077-000088"}
	if _, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{key}); err != nil {
		t.Fatal(err)
	}
	waiting, err := srv.StartAction(acme.admin, acme.id, "restart", []string{pc}, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(hash string) int {
		t.Helper()
		_, err := a.Client.File(ctx, hash, io.Discard)
		if err == nil {
			return http.StatusOK
		}
		return client.Status(err)
	}
	poll := func() *client.News {
		t.Helper()
		n, err := a.Client.Poll(ctx, len(a.Held.Lists), verify.Position{}, "", verify.Position{}, 0, 0, 0, nil, nil, -1)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	secrets := func() int {
		t.Helper()
		s, err := a.Client.Secrets(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(s)
	}
	all := func(when string) {
		t.Helper()
		for _, h := range []string{group, isolate, restart, jobScript} {
			if got := fetch(h); got != http.StatusOK {
				t.Errorf("%s: a file: %d", when, got)
			}
		}
		if n := secrets(); n != 1 {
			t.Errorf("%s: %d secrets", when, n)
		}
		if n := poll(); len(n.Jobs) != 1 || len(n.Actions) != 1 || n.Actions[0].Action != "restart" {
			t.Errorf("%s: the jobs %d, the actions %+v", when, len(n.Jobs), n.Actions)
		}
	}
	all("before")
	if as := srv.Addresses(acme.admin, acme.id, pc); len(as) != 0 {
		t.Fatalf("addresses of a computer not lost: %+v", as)
	}

	// Lost (to be locked): cut off
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkLock, pc, now)); err != nil {
		t.Fatal(err)
	}
	for h, want := range map[string]int{group: http.StatusNotFound, restart: http.StatusNotFound, jobScript: http.StatusNotFound,
		isolate: http.StatusOK} {
		if got := fetch(h); got != want {
			t.Errorf("lost: a file: %d, want %d", got, want)
		}
	}
	if n := secrets(); n != 0 {
		t.Errorf("lost: %d secrets", n)
	}
	if _, err := a.Client.JobSecrets(ctx, jobID); client.Status(err) != http.StatusNotFound {
		t.Errorf("lost: the job's secrets: %v", err)
	}
	if _, err := srv.StartAction(acme.admin, acme.id, "restart", []string{pc}, map[string]string{}); !errors.Is(err, servertest.ErrNotForThem) {
		t.Errorf("lost: restart started: %v", err)
	}
	iso, err := srv.StartAction(acme.admin, acme.id, "isolate", []string{pc}, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if n := poll(); len(n.Jobs) != 0 || len(n.Actions) != 1 || n.Actions[0].ID != iso {
		t.Errorf("lost: the jobs %d, the actions %+v", len(n.Jobs), n.Actions)
	}
	for kind, id := range map[string]string{client.Jobs: jobID, client.Actions: waiting} {
		if err := a.Client.StartRunOf(ctx, kind, id); client.Status(err) != http.StatusConflict {
			t.Errorf("lost: a run of %s started: %v", kind, err)
		}
	}
	if err := a.Client.StartRunOf(ctx, client.Actions, iso); err != nil {
		t.Errorf("lost: the isolation didn't start: %v", err)
	}
	if _, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{key}); err != nil {
		t.Errorf("lost, to be locked: its keys refused: %v", err)
	}
	as := srv.Addresses(acme.admin, acme.id, pc)
	if len(as) != 1 || as[0].Address != "127.0.0.1" || as[0].Name != "OFFICE-03" || as[0].Ended != nil {
		t.Fatalf("lost: the addresses: %+v", as)
	}
	if _, err := srv.AddressesOf(srv.Person("person@acme.example", acme.id, "person"), acme.id, pc); err == nil {
		t.Error("a person sees the addresses")
	}

	// A wipe: the keys deleted, none taken
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeLost, verify.MarkWipe, pc, now.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{key}); !errors.Is(err, servertest.ErrWiped) {
		t.Errorf("wiped: its keys taken: %v", err)
	}
	// Not asked for: the poll leaves the keys held out (none would be said otherwise, and the agent would send them)
	n, err := a.Client.Poll(ctx, len(a.Held.Lists), verify.Position{}, "", verify.Position{}, -1, -1, -1, nil, nil, -1)
	if err != nil || n.BitLockerHeld != nil {
		t.Errorf("wiped: the keys held: %v %v", n.BitLockerHeld, err)
	}
	// The isolation's script only while its groups have the computer
	raw2, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 2, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pc, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files:   map[string]string{"groups/office/scripts/10-hello.ps1": group, "actions/isolate.ps1": isolate, "actions/restart.ps1": restart},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{"Wifi": verify.SecretHash(acme.chainID, "Wifi", salt, []byte("wifi-pw"))},
		Actions: []verify.Action{{Name: "isolate", Script: "actions/isolate.ps1", Groups: []string{"finance"}, RunAs: "system", PerHour: 4, Limit: 900},
			{Name: "restart", Script: "actions/restart.ps1", Groups: []string{"office"}, RunAs: "system", PerHour: 4, Limit: 120}}})
	st2, _ := acme.key.SignStatement(raw2, softkey.Options{})
	srv.SubmitStateSecrets(acme.admin, acme.id, st2, []servertest.Secret{{Name: "Wifi", Salt: salt, Value: []byte("wifi-pw")}})
	if got := fetch(isolate); got != http.StatusNotFound {
		t.Errorf("lost: the isolation's script, not for its groups: %d", got)
	}

	// Found: all of it again; the addresses' log ended
	if err := srv.SubmitMark(acme.admin, acme.id, acme.mark(t, verify.TypeFound, "", pc, now.Add(2*time.Minute))); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{group, restart, jobScript} {
		if got := fetch(h); got != http.StatusOK {
			t.Errorf("found: a file: %d", got)
		}
	}
	if n := secrets(); n != 1 {
		t.Errorf("found: %d secrets", n)
	}
	if n := poll(); len(n.Jobs) != 1 || len(n.Actions) != 1 || n.Actions[0].ID != waiting {
		t.Errorf("found: the jobs %d, the actions %+v", len(n.Jobs), n.Actions)
	}
	if err := a.Client.StartRunOf(ctx, client.Jobs, jobID); err != nil {
		t.Errorf("found: the job's run didn't start: %v", err)
	}
	if held, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{key}); err != nil || len(held) != 1 {
		t.Errorf("found: its keys: %v %v", held, err)
	}
	if as := srv.Addresses(acme.admin, acme.id, pc); len(as) != 1 || as[0].Ended == nil {
		t.Fatalf("found: the addresses: %+v", as)
	}
}

// The agent's marks (v1.2, requirement 30): asked for only with a way to act on them; a newer mark of this computer
// that checks is taken, kept, acted on once (and again at the start), and raises the jobs' floor; another computer's,
// an older or a forged one is refused; an admin list that drops its signer's key ends it, and the computer is acted on
// with none standing.
func TestAgentTakesMarks(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if srv.TakesMarks(pc) {
		t.Fatal("marks asked for by an agent that can't act on them")
	}
	var acted []*verify.Mark
	act := func(_ context.Context, m *verify.Mark, _ string) error { acted = append(acted, m); return nil }
	a.ActOnMark = act
	t0 := srv.Now().Truncate(time.Second)
	lost := acme.mark(t, verify.TypeLost, verify.MarkLock, pc, t0)
	if err := srv.SubmitMark(acme.admin, acme.id, lost); err != nil {
		t.Fatal(err)
	}
	if took, err := a.Step(ctx); err != nil || !took {
		t.Fatalf("the lost: %v %v", took, err)
	}
	if !srv.TakesMarks(pc) {
		t.Fatal("an agent acting on marks doesn't ask for them")
	}
	a.actOnMark(ctx)
	a.actOnMark(ctx)
	if len(acted) != 1 || acted[0] == nil || acted[0].Action != "lock" {
		t.Fatalf("acted: %+v", acted)
	}
	j := a.jobsState()
	j.mu.Lock()
	floor := j.kept.Floor
	j.mu.Unlock()
	if !floor.Equal(t0) {
		t.Fatalf("the jobs' floor: %v, not %v", floor, t0)
	}
	if at := a.markAfter(); at == nil || !at.Equal(t0) {
		t.Fatalf("mark_after: %v", at)
	}

	// Started again: the mark kept, acted on again
	b, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	b.Client.HTTP.Transport = srv.Client.Transport
	b.ActOnMark = act
	if m := b.StandingMark(); m == nil || m.Action != "lock" {
		t.Fatalf("the mark kept: %+v", m)
	}
	b.actOnMark(ctx) // before a poll answered, within MarkStartWait: not yet (a found may come)
	if len(acted) != 1 {
		t.Fatalf("acted before a poll: %+v", acted)
	}
	if _, err := b.Step(ctx); err != nil {
		t.Fatal(err)
	}
	b.actOnMark(ctx)
	if len(acted) != 2 || acted[1].Action != "lock" {
		t.Fatalf("acted at the start: %+v", acted)
	}
	// Without a poll answering, once MarkStartWait passed
	c, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	c.ActOnMark = act
	c.mu.Lock()
	c.markWait = time.Now().Add(-time.Second)
	c.mu.Unlock()
	c.actOnMark(ctx)
	if len(acted) != 3 {
		t.Fatalf("not acted after the wait: %+v", acted)
	}
	acted = acted[:2]

	// Refused: another computer's, one not after the held, one of another key
	other := acme.mark(t, verify.TypeFound, "", strings.Repeat("cd", 32), t0.Add(time.Minute))
	older := acme.mark(t, verify.TypeFound, "", pc, t0)
	stranger, _ := softkey.New(verify.ES256)
	raw, _ := verify.Marshal(verify.Mark{Format: 1, Type: "found", SignedAt: t0.Add(time.Minute), Company: acme.chainID,
		Computer: pc, Admins: 1})
	forged, _ := stranger.SignStatement(raw, softkey.Options{})
	for want, s := range map[string]verify.Signed{"a mark of another computer": other, "not after the one held": older,
		"is not one that may sign this": forged} {
		if _, err := b.take(&client.News{Mark: &s}); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	if m := b.StandingMark(); m == nil || m.Type != "lost" {
		t.Fatalf("a refused mark taken: %+v", m)
	}

	// An admin list without the signer's key: the mark ends, the computer acted on with none
	acme.replace(t, "Bob")
	if _, err := b.Step(ctx); err != nil {
		t.Fatal(err)
	}
	b.actOnMark(ctx)
	if len(acted) != 3 || acted[2] != nil || b.StandingMark() != nil {
		t.Fatalf("an ended mark: %+v", acted)
	}
	if at := b.markAfter(); at == nil || !at.Equal(t0) {
		t.Fatalf("mark_after after it ended: %v", at)
	}
	// Started again with it ended: none standing, nothing acted on, still asking after its time
	d, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	d.ActOnMark = act
	d.mu.Lock()
	d.markWait = time.Time{}
	d.mu.Unlock()
	d.actOnMark(ctx)
	if len(acted) != 3 || d.StandingMark() != nil || !d.markAt.Equal(t0) {
		t.Fatalf("an ended mark at the start: %+v %v", acted, d.markAt)
	}
	// Signed again by Bob: it stands, and is acted on
	again := acme.mark(t, verify.TypeLost, verify.MarkLock, pc, t0.Add(time.Minute))
	if err := srv.SubmitMark(acme.admin, acme.id, again); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Step(ctx); err != nil {
		t.Fatal(err)
	}
	b.actOnMark(ctx)
	if len(acted) != 4 || acted[3] == nil || b.StandingMark() == nil {
		t.Fatalf("signed again: %+v", acted)
	}
	// A new admin list and a mark under it in the same answer: the mark checked with that list
	acme.replace(t, "Carol")
	found := acme.mark(t, verify.TypeFound, "", pc, t0.Add(2*time.Minute))
	if err := srv.SubmitMark(acme.admin, acme.id, found); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if m := b.StandingMark(); m == nil || m.Type != "found" || len(b.Held.Lists) != 3 {
		t.Fatalf("a mark with its list: %+v", m)
	}
	// A mark kept that doesn't check (its file changed): none held, said once Run starts
	var hm heldMark
	if err := read(a.Dir, MarkFile, &hm); err != nil {
		t.Fatal(err)
	}
	hm.Signed.Signature[len(hm.Signed.Signature)-1] ^= 1
	if err := write(a.Dir, MarkFile, &hm); err != nil {
		t.Fatal(err)
	}
	e, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	if e.StandingMark() != nil || !e.markAt.IsZero() || !strings.Contains(e.markNote, "doesn't check") {
		t.Fatalf("a changed mark file: %v %q", e.markAt, e.markNote)
	}
}
