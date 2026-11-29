package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The secrets' values come with the state applied: those the computer's scripts declare (regardless of case) and,
// for a computer the state lists, its package sources' passwords; each checked against the state's hash, kept
// sealed, given by VerifySecrets only.
func TestSecrets(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	// A seal that is plainly not the value (DPAPI on Windows)
	a.Protect = func(b []byte) ([]byte, error) { return append([]byte("sealed:"), reverse(b)...), nil }
	a.Unprotect = func(b []byte) ([]byte, error) { return reverse(bytes.TrimPrefix(b, []byte("sealed:"))), nil }
	me := []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}}
	office := srv.File(acme.admin, acme.id, []byte("# wmanager-secrets: WIFI\nWrite-Output 'office'\n"))
	finance := srv.File(acme.admin, acme.id, []byte("# wmanager-secrets: Ledger\nWrite-Output 'finance'\n"))
	files := map[string]string{"groups/office/scripts/10-hello.ps1": office, "groups/finance/scripts/10-x.ps1": finance}
	salt := func(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }
	values := []servertest.Secret{{Name: "Wifi", Salt: salt(1), Value: []byte("wifi-pw")},
		{Name: "Ledger", Salt: salt(2), Value: []byte("ledger-pw")}, {Name: "Nexus", Salt: salt(3), Value: []byte("nexus-pw")},
		{Name: "Unused", Salt: salt(4), Value: []byte("unused-pw")}}
	hashes := map[string]string{}
	for _, v := range values {
		hashes[v.Name] = verify.SecretHash(acme.chainID, v.Name, v.Salt, v.Value)
	}
	settings := verify.DefaultSettings()
	settings.ChocolateySources = append(settings.ChocolateySources, verify.ChocolateySource{Name: "nexus",
		URL: "https://nexus.example.com/", Priority: 1, Enabled: true, User: "builder", PasswordSecret: "Nexus"})
	raw, err := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: settings, Computers: me, Files: files, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
		Secrets: hashes})
	if err != nil {
		t.Fatal(err)
	}
	st, _ := acme.key.SignStatement(raw, softkey.Options{})
	srv.SubmitStateSecrets(acme.admin, acme.id, st, values)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	sealed, _ := os.ReadFile(filepath.Join(a.Dir, SecretsFile))
	if bytes.Contains(sealed, []byte("wifi-pw")) || !bytes.HasPrefix(sealed, []byte("sealed:")) {
		t.Fatalf("kept unsealed: %q", sealed)
	}
	got := func() map[string]string {
		t.Helper()
		c, err := VerifySecrets(a.Dir, a.Managed, true, a.Unprotect)
		if err != nil {
			t.Fatal(err)
		}
		return c.Secrets
	}
	if s := got(); len(s) != 2 || s["Wifi"] != "wifi-pw" || s["Nexus"] != "nexus-pw" {
		t.Fatalf("the secrets: %v", s) // not another group's, nor one nothing declares
	}
	if c, _ := Verify(a.Dir, a.Managed); c.Secrets != nil {
		t.Fatal("verify gives the secrets unasked")
	}
	// A value the server changed (a hacked server) is left out; the secrets removed are fetched again
	srv.SpoilSecret(acme.id, "Wifi", []byte("attacker-pw"))
	os.Remove(filepath.Join(a.Dir, SecretsFile))
	if !a.Due() {
		t.Fatal("not due with its secrets removed")
	}
	if _, err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	if s := got(); len(s) != 1 || s["Nexus"] != "nexus-pw" {
		t.Fatalf("a spoiled value taken: %v", s)
	}
	if a.Due() {
		t.Fatal("due again")
	}
}

func reverse(b []byte) []byte {
	out := slices.Clone(b)
	slices.Reverse(out)
	return out
}
