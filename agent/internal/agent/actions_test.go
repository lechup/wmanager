package agent

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// An action approved in advance, started from the panel without a key: run with its parameters from the verified
// copy's script; one not for the computer's groups, out of its bounds, or past its runs an hour refused; one request
// run once.
func TestActions(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	run := &fakeRunner{out: []string{"restarting\n"}, code: 0}
	busy := false
	run.during = func() { busy = a.JobsRunning() } // the restart in the window waits for an action running
	a.Runner = run
	now := srv.Now().Truncate(time.Second)
	script := []byte("shutdown.exe /r /t ($env:WMANAGER_PARAM_DELAY * 60)\r\n")
	hash := srv.File(acme.admin, acme.id, script)
	lo, hi := int64(0), int64(60)
	restart := verify.Action{Name: "restart", Script: "actions/restart.ps1", Groups: []string{"office"}, RunAs: "system",
		Params: []verify.ActionParam{{Name: "delay", Min: &lo, Max: &hi}}, PerHour: 2, Limit: 120}
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{"actions/restart.ps1": hash}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{}, Actions: []verify.Action{restart}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(acme.admin, acme.id, st)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	me := []string{a.Identity.Computer}

	// Started, run once with its parameter, from the copy's script
	id, err := srv.StartAction(acme.admin, acme.id, "restart", me, map[string]string{"delay": "5"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if r := srv.ActionRun(acme.id, id, a.Identity.Computer); r.Status != "done" || r.Output != "restarting\n" {
		t.Fatalf("the action's run: %+v", r)
	}
	if run.count() != 1 || run.runs[0].Params["delay"] != "5" || string(run.runs[0].Script) != string(script) || run.runs[0].Limit != 2*time.Minute {
		t.Fatalf("the run: %+v", run.runs)
	}
	if !busy || a.JobsRunning() {
		t.Fatalf("an action running isn't busy (%v), or is once ended (%v)", busy, a.JobsRunning())
	}
	// The same request again (a hacked server): not run again
	a.takeActions(ctx, []client.ActionDelivery{{ID: id, Action: "restart", Params: map[string]string{"delay": "5"}}})
	a.jobsState().wg.Wait()
	if run.count() != 1 {
		t.Fatal("a request run twice")
	}

	// The server refuses what the computer would: out of bounds, not its action
	if _, err := srv.StartAction(acme.admin, acme.id, "restart", me, map[string]string{"delay": "61"}); err == nil {
		t.Fatal("out of bounds: started")
	}
	if _, err := srv.StartAction(acme.admin, acme.id, "update-now", me, map[string]string{}); err == nil {
		t.Fatal("an action the state hasn't: started")
	}
	// The computer refuses them itself, whatever a server hands it
	for _, d := range []client.ActionDelivery{
		{ID: strings.Repeat("1", 32), Action: "restart", Params: map[string]string{"delay": "61"}},
		{ID: strings.Repeat("2", 32), Action: "restart", Params: map[string]string{"delay": "5", "extra": "x"}},
		{ID: strings.Repeat("3", 32), Action: "update-now", Params: map[string]string{}},
	} {
		a.takeActions(ctx, []client.ActionDelivery{d})
	}
	a.jobsState().wg.Wait()
	if run.count() != 1 {
		t.Fatal("an action refused ran")
	}
	// Its runs an hour (2): the second runs; a third the agent refuses itself, and the server won't start one
	id2, err := srv.StartAction(acme.admin, acme.id, "restart", me, map[string]string{"delay": "0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if r := srv.ActionRun(acme.id, id2, a.Identity.Computer); r.Status != "done" || run.count() != 2 {
		t.Fatalf("the second run: %+v, %d run", r, run.count())
	}
	a.takeActions(ctx, []client.ActionDelivery{{ID: strings.Repeat("4", 32), Action: "restart", Params: map[string]string{"delay": "0"}}})
	a.jobsState().wg.Wait()
	if run.count() != 2 {
		t.Fatal("a third run in the hour")
	}
	if _, err := srv.StartAction(acme.admin, acme.id, "restart", me, map[string]string{"delay": "1"}); err == nil {
		t.Fatal("the server started a third this hour")
	}

	// An id that isn't the server's (it names the run's files): not run, not taken
	a.Clock = func() time.Time { return time.Now().Add(2 * time.Hour) } // the hour passed: the limit doesn't stop these
	for _, bad := range []string{`..\..\Program Files\wmanager`, strings.Repeat("A", 32), ""} {
		a.takeActions(ctx, []client.ActionDelivery{{ID: bad, Action: "restart", Params: map[string]string{"delay": "0"}}})
	}
	a.jobsState().wg.Wait()
	if run.count() != 2 {
		t.Fatal("a run with an id that isn't one")
	}
	// Its script not the state's in the verified copy: refused
	copyOf := filepath.Join(a.Managed, FilesFolder, "actions", "restart.ps1")
	if err := os.WriteFile(copyOf, []byte("Remove-Item C:\\ -Recurse\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.takeActions(ctx, []client.ActionDelivery{{ID: strings.Repeat("6", 32), Action: "restart", Params: map[string]string{"delay": "0"}}})
	a.jobsState().wg.Wait()
	if run.count() != 2 {
		t.Fatal("a script that isn't the state's ran")
	}
	if err := os.WriteFile(copyOf, script, 0o600); err != nil {
		t.Fatal(err)
	}
	// The hour passed (the server's clock too): it runs again, as "action-<id>"
	srv.Advance(2 * time.Hour)
	a.Client.Now = func() time.Time { return time.Now().Add(2 * time.Hour) } // its requests signed at the server's time
	defer func() { a.Client.Now = nil }()
	id7, err := srv.StartAction(acme.admin, acme.id, "restart", me, map[string]string{"delay": "0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if run.count() != 3 || run.runs[2].ID != "action-"+id7 {
		t.Fatalf("after the hour: %d run", run.count())
	}

	// A run cut short (the agent stopped hard: a restart with no delay): told when it starts again
	a.Clock = nil
	id3, err := srv.StartAction(acme.admin, acme.id, "restart", me, map[string]string{"delay": "0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Client.StartRunOf(ctx, client.Actions, id3); err != nil {
		t.Fatal(err)
	}
	var kept jobsKept
	if err := read(a.Dir, JobsFile, &kept); err != nil {
		t.Fatal(err)
	}
	if kept.Running == nil {
		kept.Running = map[string]time.Time{}
	}
	kept.Running["action:"+id3] = time.Now()
	if err := write(a.Dir, JobsFile, &kept); err != nil {
		t.Fatal(err)
	}
	a2, err := Load(a.Dir, a.Client.Key)
	if err != nil {
		t.Fatal(err)
	}
	a2.Client, a2.Runner, a2.Managed = a.Client, run, a.Managed
	if _, err := a2.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if r := srv.ActionRun(acme.id, id3, a.Identity.Computer); r.Status != "failed" || !strings.Contains(r.Reason, "cut short") {
		t.Fatalf("an action's run cut short: %+v", r)
	}
	var after jobsKept
	if err := read(a.Dir, JobsFile, &after); err != nil || len(after.Running) != 0 {
		t.Fatalf("still running in the record: %v %v", after.Running, err)
	}
}

// The file an action leaves (the diagnostics bundle): given to the server in parts while the run runs, checked by its
// size and SHA-256, downloaded by the company's administrators only; none for a run as the user; the server refusing
// a part out of order or for a run not running.
func TestActionFile(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	bundle := make([]byte, 2*client.FilePart+12345) // three parts
	for i := range bundle {
		bundle[i] = byte(i * 7)
	}
	run := &fakeRunner{out: []string{"collected\n"}, code: 0, file: bundle}
	a.Runner = run
	now := srv.Now().Truncate(time.Second)
	script := []byte("Compress-Archive ... $env:WMANAGER_ACTION_FILE\r\n")
	hash := srv.File(acme.admin, acme.id, script)
	diag := verify.Action{Name: "diagnostics", Script: "actions/diagnostics.ps1", Groups: []string{"office"}, RunAs: "system", PerHour: 2, Limit: 900}
	asUser := verify.Action{Name: "mine", Script: "actions/mine.ps1", Groups: []string{"office"}, RunAs: "user", PerHour: 2, Limit: 900}
	raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now,
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{"actions/diagnostics.ps1": hash, "actions/mine.ps1": hash}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: map[string]string{}, Actions: []verify.Action{diag, asUser}})
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitState(acme.admin, acme.id, st)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	me := []string{a.Identity.Computer}
	id, err := srv.StartAction(acme.admin, acme.id, "diagnostics", me, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	r := srv.ActionRun(acme.id, id, a.Identity.Computer)
	if r.Status != "done" || !strings.Contains(r.Output, "is given to the server") {
		t.Fatalf("the run: %+v", r)
	}
	got, err := srv.ActionFile(acme.admin, acme.id, id, a.Identity.Computer)
	if err != nil || !bytes.Equal(got, bundle) {
		t.Fatalf("the file downloaded: %d bytes, %v", len(got), err)
	}
	if _, err := os.Stat(run.runs[0].File); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the file left on the computer after it was given")
	}
	person := srv.Person("person@example.com", acme.id, "person")
	if _, err := srv.ActionFile(person, acme.id, id, a.Identity.Computer); err == nil {
		t.Fatal("a person downloaded the file")
	}
	// A run as the user is given no place for a file
	id2, err := srv.StartAction(acme.admin, acme.id, "mine", me, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.jobsState().wg.Wait()
	if len(run.runs) > 1 && run.runs[1].File != "" {
		t.Fatal("a run as the user given a place for a file")
	}
	if _, err := srv.ActionFile(acme.admin, acme.id, id2, a.Identity.Computer); err == nil {
		t.Fatal("a file of a run as the user")
	}
	// The server: a part for a run not running, out of order
	if err := a.Client.PutFilePart(ctx, id, 0, []byte("x")); client.Status(err) != http.StatusConflict {
		t.Fatalf("a part for a run ended: %v", err)
	}
	id3, err := srv.StartAction(acme.admin, acme.id, "diagnostics", me, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Client.StartRunOf(ctx, client.Actions, id3); err != nil {
		t.Fatal(err)
	}
	if err := a.Client.PutFilePart(ctx, id3, 1, []byte("x")); client.Status(err) != http.StatusConflict {
		t.Fatalf("a part out of order: %v", err)
	}
	if err := a.Client.PutFilePart(ctx, id3, 0, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := a.Client.EndFile(ctx, id3, 3, strings.Repeat("0", 64)); client.Status(err) != http.StatusConflict {
		t.Fatalf("a file whose SHA-256 isn't its parts': %v", err)
	}
	if _, err := srv.ActionFile(acme.admin, acme.id, id3, a.Identity.Computer); err == nil {
		t.Fatal("a file whose SHA-256 wasn't its parts' kept")
	}
}
