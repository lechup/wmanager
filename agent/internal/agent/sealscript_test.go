package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/seal"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
)

// A script's seal and open: to and from computers the state applied lists, for scripts' purposes alone, the name and
// the job as sealed; the agent's own purposes never opened by a script.
func TestSealForScripts(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme, globex := newCompany(t, srv, "Acme"), newCompany(t, srv, "Globex")
	var agents []*Agent
	for _, co := range []*company{acme, acme, acme, globex} {
		x := enrolled(t, co)
		x.Clock, x.Client.Now = srv.Now, srv.Now
		x.Log = slog.New(slog.DiscardHandler)
		x.Managed = filepath.Join(t.TempDir(), "managed")
		agents = append(agents, x)
	}
	a, b, c, e := agents[0], agents[1], agents[2], agents[3]
	keys := map[*Agent]*rsa.PrivateKey{}
	for _, x := range agents {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		keys[x] = k
		x.SealKey = (&fakeSealKey{key: der}).open
		x.shipSealKey(ctx)
	}
	decrypt := func(x *Agent) func([]byte) ([]byte, error) {
		return func(ct []byte) ([]byte, error) { return rsa.DecryptOAEP(sha256.New(), nil, keys[x], ct, nil) }
	}
	secret := []byte("the office's Wi-Fi password")

	// No state applied: nothing sealed
	if _, _, err := a.SealForScripts(ctx, a.Managed, "wifi", "job-1", []string{b.Identity.Computer}, secret); !errors.Is(err, ErrCopy) {
		t.Fatalf("no state applied: %v", err)
	}
	// The state lists a and b, not c (just enrolled)
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 1, []verify.Computer{
		{ID: a.Identity.Computer, Name: "OFFICE-01", Groups: []string{}},
		{ID: b.Identity.Computer, Name: "OFFICE-02", Groups: []string{}}}, map[string]string{}))
	for _, x := range []*Agent{a, b, c} {
		if _, err := x.Step(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, err := x.Apply(ctx); err != nil || !ok {
			t.Fatalf("applied: %v %v", ok, err)
		}
	}

	// To b, itself, not c (not listed) nor another company's; each once
	sealed, unsealed, err := a.SealForScripts(ctx, a.Managed, "wifi", "job-1",
		[]string{b.Identity.Computer, c.Identity.Computer, a.Identity.Computer, b.Identity.Computer, e.Identity.Computer}, secret)
	if err != nil || len(sealed) != 2 || sealed[0].Receiver != b.Identity.Computer || sealed[1].Receiver != a.Identity.Computer ||
		len(unsealed) != 2 || unsealed[0].Computer != c.Identity.Computer || unsealed[1].Computer != e.Identity.Computer ||
		!strings.Contains(unsealed[0].Why, "lists") || sealed[0].Purpose != "script:wifi" || sealed[0].Job != "job-1" {
		t.Fatalf("sealed %+v, unsealed %+v: %v", sealed, unsealed, err)
	}
	toB, toA := sealed[0], sealed[1]

	// b opens its own, for the name and the job sealed
	if got, err := b.OpenForScripts(b.Managed, "wifi", "job-1", toB, decrypt(b)); err != nil || string(got) != string(secret) {
		t.Fatalf("opened: %q %v", got, err)
	}
	if got, err := a.OpenForScripts(a.Managed, "wifi", "job-1", toA, decrypt(a)); err != nil || string(got) != string(secret) {
		t.Fatalf("sealed to itself: %q %v", got, err)
	}
	never := func([]byte) ([]byte, error) { t.Fatal("decrypted though refused"); return nil, nil }
	for _, c := range []struct {
		name, job string
		s         seal.Sealed
		who       *Agent
		want      error
	}{
		{"vpn", "job-1", toB, b, seal.ErrNotOurs},
		{"wifi", "job-2", toB, b, seal.ErrNotOurs},
		{"wifi", "job-1", toA, b, seal.ErrNotOurs},
	} {
		if _, err := c.who.OpenForScripts(c.who.Managed, c.name, c.job, c.s, never); !errors.Is(err, c.want) {
			t.Errorf("%s %s to %s: %v", c.name, c.job, c.s.Receiver, err)
		}
	}

	// Sealed by c, which the state doesn't list: b doesn't open it
	fromC, _, err := c.SealForScripts(ctx, c.Managed, "wifi", "job-1", []string{b.Identity.Computer}, secret)
	if err != nil || len(fromC) != 1 {
		t.Fatalf("c sealed: %v %v", fromC, err)
	}
	if _, err := b.OpenForScripts(b.Managed, "wifi", "job-1", fromC[0], never); !errors.Is(err, seal.ErrSealer) {
		t.Fatalf("a sealer not listed: %v", err)
	}

	// What the agent seals for itself (the second factor's) a script doesn't open, whatever name it gives
	me, _ := a.Client.SPKI()
	rb, _, err := a.receivers(ctx, []string{b.Identity.Computer})
	if err != nil {
		t.Fatal(err)
	}
	own, err := seal.Seal(rb[b.Identity.Computer], me, a.Client.Key.SignDigest, "second-factor", "enrol-1", secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"second-factor", "enrol-1"} {
		if _, err := b.OpenForScripts(b.Managed, name, "enrol-1", own, never); !errors.Is(err, seal.ErrNotOurs) {
			t.Errorf("the agent's own, as %s: %v", name, err)
		}
	}

	// Names that aren't
	for _, name := range []string{"", "Wifi", "script:wifi", "1wifi", "wi fi", strings.Repeat("a", 58)} {
		if _, _, err := a.SealForScripts(ctx, a.Managed, name, "job-1", []string{b.Identity.Computer}, secret); !errors.Is(err, ErrScriptName) {
			t.Errorf("seal %q: %v", name, err)
		}
		if _, err := b.OpenForScripts(b.Managed, name, "job-1", toB, never); !errors.Is(err, ErrScriptName) {
			t.Errorf("open %q: %v", name, err)
		}
	}
	if _, err := ScriptPurpose(strings.Repeat("a", 57)); err != nil {
		t.Errorf("the longest name: %v", err)
	}

	// b offline longer than 7 days: not sealed to, and why
	srv.Advance(8 * 24 * time.Hour)
	a.sealGiven = nil
	a.shipSealKey(ctx)
	sealed, unsealed, err = a.SealForScripts(ctx, a.Managed, "wifi", "job-1", []string{b.Identity.Computer, a.Identity.Computer}, secret)
	if err != nil || len(sealed) != 1 || sealed[0].Receiver != a.Identity.Computer || len(unsealed) != 1 ||
		!strings.Contains(unsealed[0].Why, "no sealing key") {
		t.Fatalf("b offline: %+v %+v %v", sealed, unsealed, err)
	}
}
