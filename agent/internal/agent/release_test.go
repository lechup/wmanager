package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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

// The payload's release (stage 6c): the version the state names fetched from the server and kept once its ZIP is
// the one the state names, SHA256SUMS names it, and SHA256SUMS is signed with the release certificate the state
// names; verify names it for the payload. Another certificate's, or a ZIP the state doesn't name, isn't kept.
func TestPrepareRelease(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	files, certHash := srv.Release("v1.3.0")
	hash := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	serial := int64(0)
	state := func(release string, zip []byte) {
		t.Helper()
		serial++
		raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
			Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: serial, Server: srv.URL, Release: release,
			Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
			Files: map[string]string{}, Secrets: map[string]string{}, Actions: []verify.Action{},
			Version: verify.Version{Name: "v1.3.0", Files: map[string]string{"wmanager-v1.3.0.zip": hash(zip), "wmanager-agent.exe": hash(files["wmanager-agent.exe"])}}})
		st, _ := acme.key.SignStatement(raw, softkey.Options{})
		srv.SubmitState(acme.admin, acme.id, st)
		if _, err := a.Step(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Apply(ctx); err != nil {
			t.Fatal(err)
		}
		a.releaseFor, a.releaseAt = "", time.Time{}
	}
	kept := releasePath(a.Dir, "v1.3.0")

	// Another release certificate than the one that signs it: not kept, tried again in an hour
	state(strings.Repeat("ab", 32), files["wmanager-v1.3.0.zip"])
	a.prepareRelease(ctx)
	if _, err := os.Stat(kept); err == nil || a.releaseFor != "v1.3.0" {
		t.Fatal("another certificate's release kept")
	}
	// A ZIP the state doesn't name
	state(certHash, []byte("another payload"))
	a.prepareRelease(ctx)
	if _, err := os.Stat(kept); err == nil {
		t.Fatal("a ZIP the state doesn't name kept")
	}
	// The state's: kept, and named for the payload
	state(certHash, files["wmanager-v1.3.0.zip"])
	a.prepareRelease(ctx)
	if b, err := os.ReadFile(kept); err != nil || string(b) != string(files["wmanager-v1.3.0.zip"]) {
		t.Fatalf("the release kept: %v", err)
	}
	c, err := Verify(a.Dir, a.Managed)
	if err != nil || c.ReleaseZip != kept || c.Version.Name != "v1.3.0" {
		t.Fatalf("verify's view: %+v %v", c, err)
	}
	// Changed on the disk: not named any more
	os.WriteFile(kept, []byte("changed"), 0o600)
	if c, err := Verify(a.Dir, a.Managed); err != nil || c.ReleaseZip != "" {
		t.Fatalf("a changed ZIP named: %+v %v", c, err)
	}
}

// A release the server was too busy to send (429, as in a rollout) is asked for again within minutes, spread; one
// that failed otherwise, in an hour.
func TestReleaseWait(t *testing.T) {
	busy := fmt.Errorf("SHA256SUMS: %w", &client.Error{Status: http.StatusTooManyRequests, Message: "busy"})
	seen := map[time.Duration]bool{}
	for range 50 {
		d := releaseWait(busy)
		if d < releaseBusy/2 || d > releaseBusy*3/2 {
			t.Fatalf("busy: %v", d)
		}
		seen[d] = true
	}
	if len(seen) < 2 {
		t.Fatal("busy: the same wait each time")
	}
	for _, err := range []error{&client.Error{Status: http.StatusNotFound, Message: "no such file of a release"},
		errors.New("the release's certificate isn't the one the state names")} {
		if d := releaseWait(err); d != releaseRetry {
			t.Fatalf("%v: %v", err, d)
		}
	}
}
