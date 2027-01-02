package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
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

	// The commands, as a script runs them
	run := func(x *Agent, cmd string, in []byte, openKey func() (func([]byte) ([]byte, error), func(), error), args ...string) (int, string, string) {
		srv.Advance(time.Second)
		var out, errw bytes.Buffer
		code := x.SealCommand(ctx, x.Managed, cmd, args, bytes.NewReader(in), &out, &errw, openKey)
		return code, out.String(), errw.String()
	}
	opened := 0
	keyOf := func(x *Agent) func() (func([]byte) ([]byte, error), func(), error) {
		return func() (func([]byte) ([]byte, error), func(), error) { opened++; return decrypt(x), func() {}, nil }
	}
	noKey := func() (func([]byte) ([]byte, error), func(), error) {
		t.Error("the key opened though refused first")
		return nil, nil, errors.New("no key")
	}
	for _, u := range []struct {
		cmd  string
		args []string
	}{
		{"seal", []string{"wifi", "job-1"}}, {"open", []string{"wifi"}}, {"open", []string{"wifi", "job-1", "x"}},
		{"seal", []string{"Wifi", "job-1", b.Identity.Computer}}, {"seal", []string{"wifi", "job 1", b.Identity.Computer}},
		{"open", []string{"wifi", strings.Repeat("j", 129)}}, {"opne", []string{"wifi", "job-1"}},
	} {
		if code, out, errw := run(a, u.cmd, secret, noKey, u.args...); code != 2 || out != "" || !strings.Contains(errw, "wmanager-agent") {
			t.Errorf("%s %q: %d %q %q", u.cmd, u.args, code, out, errw)
		}
	}
	code, out, errw := run(a, "seal", secret, noKey, "wifi", "job-1", b.Identity.Computer, c.Identity.Computer)
	var res struct {
		Sealed   []seal.Sealed `json:"sealed"`
		Unsealed []Unsealed    `json:"unsealed"`
	}
	if err := json.Unmarshal([]byte(out), &res, json.RejectUnknownMembers(true)); err != nil || code != 3 ||
		len(res.Sealed) != 1 || len(res.Unsealed) != 1 || res.Unsealed[0].Computer != c.Identity.Computer ||
		!strings.Contains(errw, "not sealed to "+c.Identity.Computer) || strings.Contains(out+errw, string(secret)) {
		t.Fatalf("sealed partly: %d %q %q: %v", code, out, errw, err)
	}
	blob, _ := json.Marshal(res.Sealed[0])
	if code, out, errw := run(b, "open", blob, keyOf(b), "wifi", "job-1"); code != 0 || out != string(secret) || errw != "" || opened != 1 {
		t.Errorf("opened: %d %q %q", code, out, errw)
	}
	if code, out, _ := run(a, "seal", secret, noKey, "wifi", "job-1", b.Identity.Computer); code != 0 || !strings.HasPrefix(out, `{"sealed":[{`) {
		t.Errorf("sealed to all: %d %q", code, out)
	}
	if code, out, _ := run(a, "seal", secret, noKey, "wifi", "job-1", c.Identity.Computer); code != 3 || !strings.HasPrefix(out, `{"sealed":[],"unsealed":[{`) {
		t.Errorf("sealed to none: %d %q", code, out)
	}
	if code, _, errw := run(a, "seal", make([]byte, seal.MaxSecret+1), noKey, "wifi", "job-1", b.Identity.Computer); code != 1 || !strings.Contains(errw, "bytes on stdin") {
		t.Errorf("a secret too long: %d %q", code, errw)
	}
	if code, _, _ := run(a, "seal", make([]byte, seal.MaxSecret), noKey, "wifi", "job-1", b.Identity.Computer); code != 0 {
		t.Errorf("the longest secret: %d", code)
	}
	var loose map[string]any
	json.Unmarshal(blob, &loose)
	loose["extra"] = 1
	extra, _ := json.Marshal(loose)
	for name, in := range map[string][]byte{"an unknown member": extra, "not JSON": []byte("x"),
		"too long": append(bytes.Repeat([]byte(" "), MaxSealedIn), blob...)} {
		if code, out, errw := run(b, "open", in, noKey, "wifi", "job-1"); code != 1 || out != "" || !strings.Contains(errw, "wmanager-agent open") {
			t.Errorf("open, %s: %d %q %q", name, code, out, errw)
		}
	}
	if code, out, errw := run(b, "open", blob, keyOf(b), "wifi", "job-2"); code != 1 || out != "" || !strings.Contains(errw, "not") {
		t.Errorf("open, another job: %d %q %q", code, out, errw)
	}
	if code, out, errw := run(b, "open", blob, func() (func([]byte) ([]byte, error), func(), error) {
		return nil, nil, errors.New("no sealing key yet")
	}, "wifi", "job-1"); code != 1 || out != "" || !strings.Contains(errw, "no sealing key yet") {
		t.Errorf("open with no key: %d %q %q", code, out, errw)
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
