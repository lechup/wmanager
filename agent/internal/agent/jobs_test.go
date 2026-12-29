package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"

	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

type fakeRunner struct {
	mu   sync.Mutex
	runs []JobRun
	out  []string
	code int
	file []byte // left where a run may leave one (JobRun.File)
	// during is called while a run runs (nil: nothing)
	during func()
}

func (f *fakeRunner) Run(ctx context.Context, r JobRun, out func(string)) (*int, error) {
	f.mu.Lock()
	f.runs = append(f.runs, r)
	lines := f.out
	code := f.code
	file := f.file
	during := f.during
	f.mu.Unlock()
	if during != nil {
		during()
	}
	if file != nil && r.File != "" {
		if err := os.WriteFile(r.File, file, 0o600); err != nil {
			return nil, err
		}
	}
	for _, l := range lines {
		out(l)
	}
	return &code, nil
}

func (f *fakeRunner) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.runs) }

// A signed job: handed at the poll, checked, its script and secrets fetched and checked, run once, its output given
// as it comes with the secrets masked, its end told; one past its time (by the agent's floor, whatever its clock),
// not naming it, or not signed by an administrator, refused; one whose time hasn't come, run when it comes.
func TestSignedJobs(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	run := &fakeRunner{out: []string{"the secret: wifi", "-pw\npartial", " line\n", "last"}, code: 3}
	a.Runner = run
	now := srv.Now().Truncate(time.Second)
	clock := now
	var clockMu sync.Mutex
	a.Clock = func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return clock }
	salt := bytes.Repeat([]byte{1}, 16)
	values := []servertest.Secret{{Name: "Wifi", Salt: salt, Value: []byte("wifi-pw")}}
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{"Wifi": verify.SecretHash(acme.chainID, "Wifi", salt, []byte("wifi-pw"))}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitStateSecrets(acme.admin, acme.id, st, values)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	script := []byte("Write-Output \"the secret: $env:WMANAGER_SECRET_WIFI\"\n")
	hash := srv.File(acme.admin, acme.id, script)
	job := func(signedAt, start, expires time.Time, computers []string, by *softkey.Key) (verify.Signed, string) {
		id := make([]byte, 16)
		rand.Read(id)
		raw, err := verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: signedAt, Company: acme.chainID,
			ID: hex.EncodeToString(id), Computers: computers, Script: hash, RunAs: "system", Secrets: []string{"Wifi"},
			StartAfter: start, Expires: expires, Limit: 60})
		if err != nil {
			t.Fatal(err)
		}
		if by == nil {
			by = acme.key
		}
		s, err := by.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return s, hex.EncodeToString(id)
	}
	me := []string{a.Identity.Computer}
	wait := func() { a.jobsState().wg.Wait() }

	// Handed at the poll and run, once
	s1, id1 := job(now, now, now.Add(time.Hour), me, nil)
	srv.SubmitJob(acme.admin, acme.id, s1)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	wait()
	if run.count() != 1 || string(run.runs[0].Script) != string(script) || run.runs[0].Secrets["Wifi"] != "wifi-pw" ||
		run.runs[0].Limit != time.Minute || run.runs[0].RunAs != "system" {
		t.Fatalf("the run: %+v", run.runs)
	}
	r := srv.JobRun(acme.id, id1, a.Identity.Computer)
	if r.Status != "done" || r.ExitCode == nil || *r.ExitCode != 3 || r.Output != "the secret: ***\npartial line\nlast\n" {
		t.Fatalf("the run on the server: %+v %q", r, r.Output)
	}
	a.takeJob(ctx, s1) // handed again (a hacked server): it ran here already
	wait()
	if run.count() != 1 {
		t.Fatal("a job run twice")
	}

	// The clock went back three hours: a job the server would hand (its own clock) past its time by the agent's floor
	clockMu.Lock()
	clock = now.Add(-3 * time.Hour)
	clockMu.Unlock()
	s2, id2 := job(now.Add(-2*time.Hour), now.Add(-2*time.Hour), now.Add(-30*time.Minute), me, nil)
	a.takeJob(ctx, s2)
	wait()
	if run.count() != 1 {
		t.Fatal("a job past its time run: the floor didn't hold")
	}
	_ = id2
	// Not naming this computer, or signed by a key not the administrators': refused
	other, _ := softkey.New(verify.ES256)
	for _, s := range []verify.Signed{
		func() verify.Signed {
			s, _ := job(now, now, now.Add(time.Hour), []string{strings.Repeat("e", 64)}, nil)
			return s
		}(),
		func() verify.Signed { s, _ := job(now, now, now.Add(time.Hour), me, other); return s }(),
	} {
		a.takeJob(ctx, s)
	}
	wait()
	if run.count() != 1 {
		t.Fatal("a job refused ran")
	}
	// Refused on the server: told
	s3, id3 := job(now, now, now.Add(time.Hour), me, nil)
	srv.SubmitJob(acme.admin, acme.id, s3)
	clockMu.Lock()
	clock = now.Add(2 * time.Hour) // past its expiry by the agent's own clock
	clockMu.Unlock()
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	wait()
	if r := srv.JobRun(acme.id, id3, a.Identity.Computer); r.Status != "refused" || !strings.Contains(r.Reason, "expired") || run.count() != 1 {
		t.Fatalf("a job past its time on the agent's clock: %+v", r)
	}

	// Its time not come: run when it comes
	clockMu.Lock()
	clock = now
	clockMu.Unlock()
	s4, id4 := job(now, now.Add(time.Second), now.Add(time.Hour), me, nil)
	srv.SubmitJob(acme.admin, acme.id, s4)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if run.count() != 1 {
		t.Fatal("a job run before its time")
	}
	clockMu.Lock()
	clock = now.Add(2 * time.Second)
	clockMu.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	for run.count() < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	wait()
	if r := srv.JobRun(acme.id, id4, a.Identity.Computer); r.Status != "done" {
		t.Fatalf("a job when its time came: %+v", r)
	}
}

// blockRunner runs until it is let go.
type blockRunner struct {
	mu      sync.Mutex
	started []string
	release chan struct{}
}

func (b *blockRunner) Run(ctx context.Context, r JobRun, out func(string)) (*int, error) {
	b.mu.Lock()
	b.started = append(b.started, r.ID)
	b.mu.Unlock()
	select {
	case <-b.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	code := 0
	return &code, nil
}

func (b *blockRunner) count() int { b.mu.Lock(); defer b.mu.Unlock(); return len(b.started) }

// The record of the jobs, and what the review asked of them: a job waiting for a free place checked again when its
// turn comes; the floor not raised from a day ahead; the record kept across a restart, a run cut short told then, and
// a record that can't be read running nothing; a secret that doesn't check, or another computer, getting nothing.
func TestSignedJobsRecord(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	b := enrolled(t, acme) // another computer of the company
	block := &blockRunner{release: make(chan struct{})}
	a.Runner = block
	now := srv.Now().Truncate(time.Second)
	clock := now
	var clockMu sync.Mutex
	setClock := func(t time.Time) { clockMu.Lock(); clock = t; clockMu.Unlock() }
	a.Clock = func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return clock }
	salt := bytes.Repeat([]byte{1}, 16)
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}},
			{ID: b.Identity.Computer, Name: "OFFICE-04", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{"Wifi": verify.SecretHash(acme.chainID, "Wifi", salt, []byte("wifi-pw"))}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitStateSecrets(acme.admin, acme.id, st, []servertest.Secret{{Name: "Wifi", Salt: salt, Value: []byte("wifi-pw")}})
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	hash := srv.File(acme.admin, acme.id, []byte("Write-Output 1\n"))
	job := func(signedAt, expires time.Time, secrets []string) (verify.Signed, string) {
		id := make([]byte, 16)
		rand.Read(id)
		raw, _ := verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: signedAt, Company: acme.chainID,
			ID: hex.EncodeToString(id), Computers: []string{a.Identity.Computer}, Script: hash, RunAs: "system", Secrets: secrets,
			StartAfter: signedAt, Expires: expires, Limit: 60})
		s, _ := acme.key.SignStatement(raw, softkey.Options{})
		return s, hex.EncodeToString(id)
	}
	waitFor := func(n int) {
		deadline := time.Now().Add(10 * time.Second)
		for block.count() < n && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if block.count() != n {
			t.Fatalf("%d jobs started, not %d", block.count(), n)
		}
	}

	// Four run (MaxRunning); the fifth waits for a place, and is past its time when it comes
	var ids []string
	for range MaxRunning {
		s, id := job(now, now.Add(time.Hour), nil)
		srv.SubmitJob(acme.admin, acme.id, s)
		ids = append(ids, id)
	}
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(MaxRunning)
	late, lateID := job(now, now.Add(time.Minute), nil) // handed once the four run: it waits for a place
	srv.SubmitJob(acme.admin, acme.id, late)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	// Another computer of the company: none of a's runs, script or secrets
	if err := b.Client.StartRun(ctx, ids[0]); client.Status(err) != http.StatusConflict {
		t.Fatalf("another computer starts a's run: %v", err)
	}
	if err := b.Client.RunOutput(ctx, ids[0], "x"); client.Status(err) != http.StatusConflict {
		t.Fatalf("another computer writes a's output: %v", err)
	}
	if _, err := b.Client.JobSecrets(ctx, ids[0]); client.Status(err) != http.StatusNotFound {
		t.Fatalf("another computer reads a's job's secrets: %v", err)
	}
	if _, err := b.Client.File(ctx, hash, io.Discard); err == nil {
		t.Fatal("another computer fetches a's job's script")
	}
	setClock(now.Add(2 * time.Minute))
	close(block.release)
	a.jobsState().wg.Wait()
	if block.count() != MaxRunning {
		t.Fatal("a job past its time when its turn came ran")
	}
	if r := srv.JobRun(acme.id, lateID, a.Identity.Computer); r.Status != "refused" || !strings.Contains(r.Reason, "expired") {
		t.Fatalf("the late job: %+v", r)
	}

	// A job signed more than a day ahead doesn't raise the floor (it waits for its start)
	ahead, _ := job(now.Add(30*time.Hour), now.Add(40*time.Hour), nil)
	a.takeJob(ctx, ahead)
	a.jobsState().mu.Lock()
	floor := a.jobsState().kept.Floor
	a.jobsState().mu.Unlock()
	if floor.After(now.Add(2 * time.Minute).Add(FloorAhead)) {
		t.Fatalf("the floor raised to %s from a job signed a day and more ahead", floor)
	}

	// A secret whose value doesn't check: the job doesn't run
	block.release = make(chan struct{})
	srv.SpoilSecret(acme.id, "Wifi", []byte("not-the-value"))
	setClock(now)
	spoiled, spoiledID := job(now, now.Add(time.Hour), []string{"Wifi"})
	srv.SubmitJob(acme.admin, acme.id, spoiled)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if r := srv.JobRun(acme.id, spoiledID, a.Identity.Computer); r.Status != "failed" || !strings.Contains(r.Reason, "no value that checks") {
		t.Fatalf("a job with a secret that doesn't check: %+v", r)
	}

	// Started, then the agent stopped: told when it starts again; the record kept (not run again)
	s1, id1 := job(now, now.Add(time.Hour), nil)
	srv.SubmitJob(acme.admin, acme.id, s1)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(MaxRunning + 1)
	stop()
	a.waitJobs(10 * time.Second)
	if r := srv.JobRun(acme.id, id1, a.Identity.Computer); r.Status != "failed" || !strings.Contains(r.Reason, "agent stopped") {
		t.Fatalf("a job the agent stopped: %+v", r)
	}
	a2, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	a2.Client, a2.Runner, a2.Clock = a.Client, block, a.Clock
	a2.takeJob(context.Background(), s1)
	a2.jobsState().wg.Wait()
	if block.count() != MaxRunning+1 {
		t.Fatal("a job run again after the agent started again")
	}
	// A run started and not ended when the agent stopped hard (a crash): told when it starts again
	s3, id3 := job(now, now.Add(time.Hour), nil)
	srv.SubmitJob(acme.admin, acme.id, s3)
	if err := a.Client.StartRun(context.Background(), id3); err != nil {
		t.Fatal(err)
	}
	var kept jobsKept
	if err := read(a.Dir, JobsFile, &kept); err != nil {
		t.Fatal(err)
	}
	if kept.Running == nil {
		kept.Running = map[string]time.Time{}
	}
	kept.Running[id3], kept.Seen[id3] = time.Now(), now.Add(time.Hour)
	if err := write(a.Dir, JobsFile, &kept); err != nil {
		t.Fatal(err)
	}
	a4, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	a4.Client, a4.Runner, a4.Clock = a.Client, block, a.Clock
	if _, err := a4.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := srv.JobRun(acme.id, id3, a.Identity.Computer); r.Status != "failed" || !strings.Contains(r.Reason, "cut short") {
		t.Fatalf("a run cut short by a crash: %+v", r)
	}
	var after jobsKept // a fresh one: reading into kept would keep its map
	if err := read(a.Dir, JobsFile, &after); err != nil || len(after.Running) != 0 {
		t.Fatalf("the record after telling it: running %v %v", after.Running, err)
	}

	// A record that can't be read: nothing runs
	if err := os.WriteFile(filepath.Join(a.Dir, JobsFile), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	a3, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	a3.Client, a3.Runner, a3.Clock = a.Client, block, a.Clock
	s2, id2 := job(now, now.Add(time.Hour), nil)
	srv.SubmitJob(acme.admin, acme.id, s2)
	if _, err := a3.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	a3.jobsState().wg.Wait()
	if r := srv.JobRun(acme.id, id2, a.Identity.Computer); r.Status != "refused" || !strings.Contains(r.Reason, "can't read its record") {
		t.Fatalf("a job with the record unreadable: %+v", r)
	}
}

// What is asked again: a server busy, down or out of reach; not a file that isn't its hash, nor a refusal.
func TestPassing(t *testing.T) {
	for err, want := range map[error]bool{
		&client.Error{Status: http.StatusTooManyRequests}:    true,
		&client.Error{Status: http.StatusServiceUnavailable}: true,
		&client.Error{Status: http.StatusNotFound}:           false,
		&client.Error{Status: http.StatusConflict}:           false,
		client.ErrFileHash: false,
		&url.Error{Op: "Get", URL: "https://x", Err: io.EOF}:           true,
		fmt.Errorf("fetching: %w", &url.Error{Op: "Get", Err: io.EOF}): true,
	} {
		if passing(err) != want {
			t.Errorf("%v: %v", err, !want)
		}
	}
}

// A signed stop: a job running ended (told as stopped, by whom); one waiting for its start doesn't run when it comes;
// a stop not naming this computer, or not signed by an administrator, does nothing.
func TestSignedStops(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	block := &blockRunner{release: make(chan struct{})}
	a.Runner = block
	now := srv.Now().Truncate(time.Second)
	clock := now
	var clockMu sync.Mutex
	a.Clock = func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return clock }
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(acme.admin, acme.id, st)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	hash := srv.File(acme.admin, acme.id, []byte("Start-Sleep 600\n"))
	job := func(start time.Time) (verify.Signed, string) {
		id := make([]byte, 16)
		rand.Read(id)
		raw, _ := verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: now, Company: acme.chainID,
			ID: hex.EncodeToString(id), Computers: []string{a.Identity.Computer}, Script: hash, RunAs: "system", Secrets: []string{},
			StartAfter: start, Expires: now.Add(2 * time.Hour), Limit: 600})
		s, _ := acme.key.SignStatement(raw, softkey.Options{})
		return s, hex.EncodeToString(id)
	}
	stop := func(id string, computers []string, by *softkey.Key) verify.Signed {
		raw, _ := verify.Marshal(verify.Stop{Format: verify.Format, Type: verify.TypeStop, SignedAt: now, Company: acme.chainID,
			Job: id, Computers: computers})
		s, _ := by.SignStatement(raw, softkey.Options{})
		return s
	}

	// Running: ended
	s1, id1 := job(now)
	srv.SubmitJob(acme.admin, acme.id, s1)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for block.count() < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	// One signed by another key, and one not naming this computer: nothing
	other, _ := softkey.New(verify.ES256)
	a.takeStops(ctx, []client.Delivery{{Seq: 0, Signed: stop(id1, []string{a.Identity.Computer}, other)},
		{Seq: 0, Signed: stop(id1, []string{strings.Repeat("e", 64)}, acme.key)}})
	time.Sleep(200 * time.Millisecond)
	if r := srv.JobRun(acme.id, id1, a.Identity.Computer); r.Status != "running" {
		t.Fatalf("a stop that isn't one ended the job: %+v", r)
	}
	srv.SubmitStop(acme.admin, acme.id, stop(id1, []string{a.Identity.Computer}, acme.key))
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if r := srv.JobRun(acme.id, id1, a.Identity.Computer); r.Status != "stopped" || !strings.Contains(r.Reason, "Anna") {
		t.Fatalf("the job stopped: %+v", r)
	}

	// Waiting for its start: the server stops its run; the agent, which has it, doesn't run it when it comes
	s2, id2 := job(now.Add(time.Hour))
	srv.SubmitJob(acme.admin, acme.id, s2)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	srv.SubmitStop(acme.admin, acme.id, stop(id2, []string{a.Identity.Computer}, acme.key))
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if r := srv.JobRun(acme.id, id2, a.Identity.Computer); r.Status != "stopped" {
		t.Fatalf("a run waiting, stopped on the server: %+v", r)
	}
	clockMu.Lock()
	clock = now.Add(61 * time.Minute)
	clockMu.Unlock()
	a.takeJob(ctx, s2) // its start come (as the timer would)
	a.jobsState().wg.Wait()
	if block.count() != 1 {
		t.Fatal("a job stopped before its start ran")
	}

	// A stop before its job comes (the job handed later): kept, and the job doesn't run
	s3, id3 := job(now)
	a.takeStops(ctx, []client.Delivery{{Seq: 0, Signed: stop(id3, []string{a.Identity.Computer}, acme.key)}})
	a.takeJob(ctx, s3)
	a.jobsState().wg.Wait()
	if block.count() != 1 {
		t.Fatal("a job whose stop came first ran")
	}
	var kept jobsKept
	if err := read(a.Dir, JobsFile, &kept); err != nil || kept.Stopped[id3].By != "Anna" {
		t.Fatalf("the stop kept: %+v %v", kept.Stopped, err)
	}
}

// signRunner is a fake Runner that runs jobs as the person signed in, when there is one.
type signRunner struct {
	fakeRunner
	mu     sync.Mutex
	signed bool
}

func (s *signRunner) SignedIn() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.signed }

// A job run as the user, nobody signed in: it waits, not written down nor taking a place, and runs once a person signs
// in (checked again then).
func TestJobWaitsForSignIn(t *testing.T) {
	ctx := context.Background()
	was := UserWait
	UserWait = 50 * time.Millisecond
	defer func() { UserWait = was }()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	run := &signRunner{fakeRunner: fakeRunner{code: 0}}
	a.Runner = run
	now := srv.Now().Truncate(time.Second)
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(acme.admin, acme.id, st)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	hash := srv.File(acme.admin, acme.id, []byte("Write-Output $env:USERNAME\n"))
	id := strings.Repeat("ef", 16)
	raw, _ = verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: now, Company: acme.chainID, ID: id,
		Computers: []string{a.Identity.Computer}, Script: hash, RunAs: "user", Secrets: []string{}, StartAfter: now,
		Expires: now.Add(time.Hour), Limit: 60})
	js, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitJob(acme.admin, acme.id, js)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	var kept jobsKept
	read(a.Dir, JobsFile, &kept)
	if run.count() != 0 || kept.Seen[id] != (time.Time{}) || srv.JobRun(acme.id, id, a.Identity.Computer).Status != "waiting" {
		t.Fatalf("a job run as the user with nobody signed in: %d run, seen %v", run.count(), kept.Seen)
	}
	run.mu.Lock()
	run.signed = true
	run.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for run.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	a.jobsState().wg.Wait()
	if r := srv.JobRun(acme.id, id, a.Identity.Computer); r.Status != "done" || run.count() != 1 {
		t.Fatalf("once a person signed in: %+v", r)
	}
}

// A stop taken, handed again after its signer was replaced (an agent started anew gets the last days' stops): no
// refusal, as it counted when it came; a stop never taken, by a key not in the list, is one.
func TestStopRefusedOnce(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Runner = &blockRunner{release: make(chan struct{})}
	now := srv.Now().Truncate(time.Second)
	stop := func(job string, by *softkey.Key) verify.Signed {
		raw, _ := verify.Marshal(verify.Stop{Format: verify.Format, Type: verify.TypeStop, SignedAt: now, Company: acme.chainID, Job: job,
			Computers: []string{a.Identity.Computer}})
		s, _ := by.SignStatement(raw, softkey.Options{})
		return s
	}
	taken := stop(strings.Repeat("ab", 16), acme.key)
	a.takeStops(ctx, []client.Delivery{{Seq: 1, Signed: taken}})
	acme.replace(t, "Bob")
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	other, _ := softkey.New(verify.ES256)
	never := stop(strings.Repeat("cd", 16), other)
	a.takeStops(ctx, []client.Delivery{{Seq: 1, Signed: taken}, {Seq: 2, Signed: never}})
	var k refusedKept
	if err := read(a.Dir, RefusedFile, &k); err != nil {
		t.Fatal(err)
	}
	if len(k.Queue) != 1 || k.Queue[0].Fields["what"] != RefusedStop || k.Queue[0].Fields["statement"] != statementHash(never) {
		t.Fatalf("the refusals: %+v", k.Queue)
	}
}

// A job of a library item with values (v1.3, 31a): its values reach the script as WMANAGER_PARAM_<NAME>; one whose
// values break its script's rules (handed by a hacked server, past its checks) is refused, never run.
func TestJobValues(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	run := &fakeRunner{out: []string{"made"}}
	a.Runner = run
	now := srv.Now().Truncate(time.Second)
	a.Clock = func() time.Time { return now }
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(acme.admin, acme.id, st)
	if _, err := a.Step(ctx); err != nil { // its level told to the server
		t.Fatal(err)
	}
	script := []byte("# wmanager-job-value: account ^[a-z]{1,20}$\n# wmanager-job-life: 2h\nWrite-Output \"made $env:WMANAGER_PARAM_ACCOUNT\"\n")
	hash := srv.File(acme.admin, acme.id, script)
	job := func(id, account string) verify.Signed {
		raw, err := verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: now, Company: acme.chainID,
			ID: id, Computers: []string{a.Identity.Computer}, Script: hash, RunAs: "system", Secrets: []string{},
			StartAfter: now, Expires: now.Add(2 * time.Hour), Limit: 60, Item: "employee-join", Values: map[string]string{"account": account}})
		if err != nil {
			t.Fatal(err)
		}
		s, err := acme.key.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// The server takes a job with values only of the library's items (its own tests): this one comes past it, as the
	// agent checks it whatever the server
	plain := func(id string) verify.Signed {
		raw, err := verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: now, Company: acme.chainID,
			ID: id, Computers: []string{a.Identity.Computer}, Script: srv.File(acme.admin, acme.id, []byte("Write-Output 1\n")),
			RunAs: "system", Secrets: []string{}, StartAfter: now, Expires: now.Add(time.Hour), Limit: 60})
		if err != nil {
			t.Fatal(err)
		}
		s, err := acme.key.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	id1, id2 := strings.Repeat("a1", 16), strings.Repeat("b2", 16)
	srv.SubmitJob(acme.admin, acme.id, plain(id1))
	srv.ReplaceJob(acme.id, id1, job(id1, "jkowalski"))
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if run.count() != 1 || run.runs[0].Params["account"] != "jkowalski" || len(run.runs[0].Params) != 1 {
		t.Fatalf("the run: %+v", run.runs)
	}
	if r := srv.JobRun(acme.id, id1, a.Identity.Computer); r.Status != "done" {
		t.Fatalf("the run on the server: %+v", r)
	}

	// A value against its rule, past the server: refused
	srv.SubmitJob(acme.admin, acme.id, plain(id2))
	srv.ReplaceJob(acme.id, id2, job(id2, "j kowalski"))
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if run.count() != 1 {
		t.Fatalf("a job against its rules run: %+v", run.runs)
	}
	if r := srv.JobRun(acme.id, id2, a.Identity.Computer); r.Status != "refused" || !strings.Contains(r.Reason, "rule") {
		t.Fatalf("the refusal on the server: %+v", r)
	}
}

// A job's script larger than MaxScript (the review of 2026-12-29): refused by the size the server says, before it is
// read into memory, the run "failed" naming it, once (not a passing failure), never run.
func TestJobScriptTooLarge(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	run := &fakeRunner{}
	a.Runner = run
	now := srv.Now().Truncate(time.Second)
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{}, Secrets: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(acme.admin, acme.id, st)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	script := []byte("Write-Output 'a script longer than the limit lowered for the test'\n")
	hash := srv.File(acme.admin, acme.id, script)
	defer func(m int64) { MaxScript = m }(MaxScript)
	MaxScript = int64(len(script)) - 1
	id := make([]byte, 16)
	rand.Read(id)
	jraw, _ := verify.Marshal(verify.Job{Format: verify.Format, Type: verify.TypeJob, SignedAt: now, Company: acme.chainID,
		ID: hex.EncodeToString(id), Computers: []string{a.Identity.Computer}, Script: hash, RunAs: "system",
		StartAfter: now, Expires: now.Add(time.Hour), Limit: 60})
	js, _ := acme.key.SignStatement(jraw, softkey.Options{})
	srv.SubmitJob(acme.admin, acme.id, js)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	r := srv.JobRun(acme.id, hex.EncodeToString(id), a.Identity.Computer)
	if run.count() != 0 || r.Status != "failed" || !strings.Contains(r.Reason, "too large") ||
		!strings.Contains(r.Reason, fmt.Sprint(len(script))) {
		t.Fatalf("a script too large: %d runs, %+v", run.count(), r)
	}
}
