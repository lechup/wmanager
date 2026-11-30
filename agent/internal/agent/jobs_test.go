package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

type fakeRunner struct {
	mu   sync.Mutex
	runs []JobRun
	out  []string
	code int
}

func (f *fakeRunner) Run(ctx context.Context, r JobRun, out func(string)) (*int, error) {
	f.mu.Lock()
	f.runs = append(f.runs, r)
	lines := f.out
	code := f.code
	f.mu.Unlock()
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
