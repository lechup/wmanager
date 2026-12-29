package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The agent's own update (stage 6c): the agent the state names, when it isn't this one, fetched, checked and handed
// to the platform with its record (trying, its deadline); then not again while that's under way or after it failed;
// one the platform can't put in place is recorded failed; none when it is this one.
func TestSelfUpdate(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	newAgent := []byte("MZ the new agent")
	files, certHash := srv.ReleaseOf("v2.0.0", newAgent, []byte("PK the payload"))
	hash := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: certHash,
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{}, Secrets: map[string]string{}, Actions: []verify.Action{},
		Version: verify.Version{Name: "v2.0.0", Files: map[string]string{"wmanager-v2.0.0.zip": hash(files["wmanager-v2.0.0.zip"]),
			AgentExe: hash(newAgent)}}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(acme.admin, acme.id, st)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	var handed string
	var got *Update
	platform := func(path string, u *Update) error {
		b, err := os.ReadFile(path)
		handed, got = string(b), u
		return err
	}

	// This agent is the one named: nothing
	a.SelfHash, a.SelfUpdate = hash(newAgent), platform
	if a.prepareSelfUpdate(ctx) || got != nil {
		t.Fatal("updated to itself")
	}
	// Another: fetched, checked, handed over, recorded
	a.SelfHash = hash([]byte("MZ the old agent"))
	if !a.prepareSelfUpdate(ctx) || handed != string(newAgent) || got.State != UpdateTrying || got.To != hash(newAgent) ||
		got.Deadline.Sub(got.At) != CheckWithin {
		t.Fatalf("the update: %+v %q", got, handed)
	}
	if u, err := ReadUpdate(a.Dir); err != nil || u.State != UpdateTrying || u.Version != "v2.0.0" {
		t.Fatalf("its record: %+v %v", u, err)
	}
	// Under way, or failed: not again until the state names another
	got = nil
	if a.prepareSelfUpdate(ctx) || got != nil {
		t.Fatal("an update tried again while under way")
	}
	WriteUpdate(a.Dir, &Update{To: hash(newAgent), State: UpdateFailed})
	if a.prepareSelfUpdate(ctx) || got != nil {
		t.Fatal("a version that failed tried again")
	}
	// One the platform can't put in place: recorded failed, the agent carries on
	os.Remove(filepath.Join(a.Dir, UpdateFile))
	a.SelfUpdate = func(string, *Update) error { return errors.New("the file is held") }
	if a.prepareSelfUpdate(ctx) {
		t.Fatal("ended for an update not made")
	}
	if u, _ := ReadUpdate(a.Dir); u == nil || u.State != UpdateFailed || u.Why != "the file is held" {
		t.Fatalf("its record: %+v", u)
	}
}

// The agent's own update waits for what it runs (the review of 2026-12-29): not handed to the platform while a job
// runs or a network's work is done; handed once they ended, the jobs' context ended with it; a job started while the
// new agent was fetched (its time came meanwhile) ended through that context and told "failed", as at a stop.
func TestSelfUpdateWaitsForRuns(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	newAgent := []byte("MZ the new agent")
	files, certHash := srv.ReleaseOf("v2.0.0", newAgent, []byte("PK the payload"))
	hash := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	now := srv.Now().Truncate(time.Second)
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: certHash,
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{}, Secrets: map[string]string{}, Actions: []verify.Action{},
		Version: verify.Version{Name: "v2.0.0", Files: map[string]string{"wmanager-v2.0.0.zip": hash(files["wmanager-v2.0.0.zip"]),
			AgentExe: hash(newAgent)}}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(acme.admin, acme.id, st)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	script := srv.File(acme.admin, acme.id, []byte("Write-Output 1\n"))
	job := func() (verify.Signed, string) {
		id := make([]byte, 16)
		rand.Read(id)
		raw, _ := verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: now, Company: acme.chainID,
			ID: hex.EncodeToString(id), Computers: []string{a.Identity.Computer}, Script: script, RunAs: "system",
			StartAfter: now, Expires: now.Add(time.Hour), Limit: 60})
		s, _ := acme.key.SignStatement(raw, softkey.Options{})
		return s, hex.EncodeToString(id)
	}
	waitFor := func(b *blockRunner, n int) error {
		for deadline := time.Now().Add(10 * time.Second); b.count() < n; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				return fmt.Errorf("%d jobs started, not %d", b.count(), n)
			}
		}
		return nil
	}
	handed := 0
	a.SelfHash = hash([]byte("MZ the old agent"))
	a.SelfUpdate = func(string, *Update) error { handed++; return nil }

	// A job runs: not handed over; nor while a network's work is done
	block := &blockRunner{release: make(chan struct{})}
	a.Runner = block
	jctx, stop := context.WithCancel(ctx)
	defer stop()
	s1, id1 := job()
	srv.SubmitJob(acme.admin, acme.id, s1)
	if _, err := a.Step(jctx); err != nil {
		t.Fatal(err)
	}
	if err := waitFor(block, 1); err != nil {
		t.Fatal(err)
	}
	if a.updateSelf(ctx, stop) || handed != 0 {
		t.Fatal("handed over while a job runs")
	}
	close(block.release)
	a.jobsState().wg.Wait()
	a.work.mu.Lock()
	a.work.running = "w1"
	a.work.mu.Unlock()
	if a.updateSelf(ctx, stop) || handed != 0 {
		t.Fatal("handed over while a network's work is done")
	}
	a.work.mu.Lock()
	a.work.running = ""
	a.work.mu.Unlock()
	// Nothing runs: handed over, the jobs' context ended, the BIOS update's lock kept
	if !a.updateSelf(ctx, stop) || handed != 1 || jctx.Err() == nil || a.biosFlash.TryLock() {
		t.Fatalf("not handed over once the job ended: %d, %v", handed, jctx.Err())
	}
	a.biosFlash.Unlock()
	if r := srv.JobRun(acme.id, id1, a.Identity.Computer); r.Status != "done" {
		t.Fatalf("the job that ran: %+v", r)
	}

	// A job started while the new agent was fetched: ended with the jobs' context, told
	os.Remove(filepath.Join(a.Dir, UpdateFile))
	block2 := &blockRunner{release: make(chan struct{})}
	a.Runner = block2
	jctx2, stop2 := context.WithCancel(ctx)
	defer stop2()
	s2, id2 := job()
	srv.SubmitJob(acme.admin, acme.id, s2)
	a.SelfUpdate = func(string, *Update) error {
		handed++
		if _, err := a.Step(jctx2); err != nil { // its time came meanwhile
			return err
		}
		return waitFor(block2, 1)
	}
	if !a.updateSelf(ctx, stop2) || handed != 2 {
		t.Fatalf("not handed over: %d", handed)
	}
	a.waitJobs(StopJobsWait)
	if r := srv.JobRun(acme.id, id2, a.Identity.Computer); r.Status != "failed" || !strings.Contains(r.Reason, "updated") {
		t.Fatalf("the job started meanwhile: %+v", r)
	}
	a.biosFlash.Unlock()
}

// What the task that puts the old program back does (the review of 2026-12-29): before the deadline nothing; at its
// time (a minute after the deadline) the old program put back; found past late, the computer off or asleep over the
// deadline (started since the swap, or more than RollbackLate past it), the new program given its time again first,
// then judged; an update over, the task goes.
func TestRollbackStep(t *testing.T) {
	at := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	trying := &Update{At: at, Deadline: at.Add(CheckWithin), State: UpdateTrying}
	bootedBefore := at.Add(-24 * time.Hour)
	for _, c := range []struct {
		name        string
		u           *Update
		now, booted time.Time
		waited      bool
		want        Rollback
	}{
		{"none", nil, at.Add(time.Hour), bootedBefore, false, RollbackNone},
		{"passed", &Update{At: at, Deadline: at.Add(CheckWithin), State: UpdatePassed}, at.Add(time.Hour), bootedBefore, false, RollbackNone},
		{"failed", &Update{At: at, Deadline: at.Add(CheckWithin), State: UpdateFailed}, at.Add(time.Hour), bootedBefore, false, RollbackNone},
		{"a start before the deadline", trying, at.Add(3 * time.Minute), at.Add(2 * time.Minute), false, RollbackLater},
		{"at its time", trying, at.Add(CheckWithin + time.Minute), bootedBefore, false, RollbackPutBack},
		{"a little late", trying, at.Add(CheckWithin + RollbackLate), bootedBefore, false, RollbackPutBack},
		{"off over the deadline", trying, at.Add(CheckWithin + 2*time.Minute), at.Add(CheckWithin + time.Minute), false, RollbackWait},
		{"asleep over the deadline", trying, at.Add(5 * time.Hour), bootedBefore, false, RollbackWait},
		{"asleep, waited", trying, at.Add(5*time.Hour + CheckWithin), bootedBefore, true, RollbackPutBack},
		{"off, waited", trying, at.Add(CheckWithin + 13*time.Minute), at.Add(CheckWithin + time.Minute), true, RollbackPutBack},
		{"passed while it waited", &Update{At: at, Deadline: at.Add(CheckWithin), State: UpdatePassed}, at.Add(5 * time.Hour), bootedBefore, true,
			RollbackNone},
	} {
		if got := RollbackStep(c.u, c.now, c.booted, c.waited); got != c.want {
			t.Errorf("%s: %d, not %d", c.name, got, c.want)
		}
	}
}

// The version's ZIP and its agent, both failing in one round, wait each its own time: neither is fetched again in
// the next rounds before it, the other's success notwithstanding.
func TestReleaseRetriesApart(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	newAgent := []byte("MZ the new agent")
	files, certHash := srv.ReleaseOf("v2.0.0", newAgent, []byte("PK the payload"))
	hash := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	serial := int64(0)
	state := func(release string) {
		t.Helper()
		serial++
		raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
			Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: serial, Server: srv.URL, Release: release,
			Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
			Files: map[string]string{}, Secrets: map[string]string{}, Actions: []verify.Action{},
			Version: verify.Version{Name: "v2.0.0", Files: map[string]string{"wmanager-v2.0.0.zip": hash(files["wmanager-v2.0.0.zip"]),
				AgentExe: hash(newAgent)}}})
		st, _ := acme.key.SignStatement(raw, softkey.Options{})
		srv.SubmitState(acme.admin, acme.id, st)
		if _, err := a.Step(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Apply(ctx); err != nil {
			t.Fatal(err)
		}
	}
	handed := false
	a.SelfHash = hash([]byte("MZ the old agent"))
	a.SelfUpdate = func(string, *Update) error { handed = true; return nil }
	kept := releasePath(a.Dir, "v2.0.0")

	// Another certificate than the release's: both fail in one round, each waiting
	state(strings.Repeat("ab", 32))
	a.prepareRelease(ctx)
	if a.prepareSelfUpdate(ctx) || handed {
		t.Fatal("an agent of another certificate's release handed over")
	}
	if !a.zipRetry.waits("v2.0.0", a.now()) || !a.agentRetry.waits("v2.0.0", a.now()) {
		t.Fatalf("their waits: %+v %+v", a.zipRetry, a.agentRetry)
	}
	// The release's certificate: neither fetched before its wait is over
	state(certHash)
	a.prepareRelease(ctx)
	if _, err := os.Stat(kept); err == nil {
		t.Fatal("the ZIP fetched again before its wait")
	}
	if a.prepareSelfUpdate(ctx) || handed {
		t.Fatal("the agent fetched again before its wait")
	}
	// The ZIP's wait over: it is kept, the agent's still waits
	a.zipRetry = retry{}
	a.prepareRelease(ctx)
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("the ZIP once its wait is over: %v", err)
	}
	if a.prepareSelfUpdate(ctx) || handed || !a.agentRetry.waits("v2.0.0", a.now()) {
		t.Fatal("the agent's wait ended by the ZIP's success")
	}
	// The agent's over: handed over
	a.agentRetry = retry{}
	if !a.prepareSelfUpdate(ctx) || !handed {
		t.Fatal("the agent once its wait is over")
	}
}
