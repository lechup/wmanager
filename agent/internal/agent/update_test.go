package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
