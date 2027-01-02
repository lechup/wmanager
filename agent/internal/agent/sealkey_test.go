package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/seal"
	"github.com/lechup/wmanager/server/servertest"
)

func rsaDER(t *testing.T, bits int) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// fakeSealKey stands for the TPM's: the key it gives, whether made now and why the one before was replaced, or an
// error; opened counts its calls.
type fakeSealKey struct {
	key      []byte
	made     bool
	replaced string
	err      error
	opened   int
}

func (f *fakeSealKey) open() ([]byte, bool, string, error) {
	f.opened++
	made := f.made
	f.made = false
	return f.key, made, f.replaced, f.err
}

// The agent gives its sealing key signed once after it starts and again at least once in 20 hours, opened anew each
// time; a key it can't have is logged once and tried again in 10 minutes; one the server refuses isn't given again
// within 20 hours; a server not reached is tried again in a minute.
func TestSealKeyGiven(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a, b := enrolled(t, acme), enrolled(t, acme)
	a.Clock, a.Client.Now = srv.Now, srv.Now
	b.Clock, b.Client.Now = srv.Now, srv.Now
	var logs bytes.Buffer
	a.Log = slog.New(slog.NewTextHandler(&logs, nil))
	posts := &counting{next: srv.Client.Transport, end: "/seal-key"}
	a.Client.HTTP.Transport = posts
	id := a.Identity.Computer
	tpm := &fakeSealKey{key: rsaDER(t, 2048), made: true}
	a.SealKey = tpm.open
	kept := func() agentproto.SignedSealKey {
		t.Helper()
		keys := srv.SealKeys(acme.id, id)
		if len(keys) != 1 {
			t.Fatalf("the server keeps %d sealing keys of the computer", len(keys))
		}
		r, err := seal.CheckKey(id, keys[0].ComputerKey, keys[0].SealKey, srv.Now())
		if err != nil || r.ID != id {
			t.Fatalf("the key kept doesn't check: %v", err)
		}
		return keys[0]
	}
	now := func() string { return srv.Now().UTC().Format(agentproto.WireGuardTimeFormat) }

	// Made and given at once
	a.shipSealKey(ctx)
	if k := kept(); k.Key != base64.StdEncoding.EncodeToString(tpm.key) || k.SignedAt != now() || posts.count() != 1 ||
		!strings.Contains(logs.String(), "the sealing key was made in the TPM") {
		t.Fatalf("the first key: %+v, %d posts, %s", k, posts.count(), logs.String())
	}
	// Not opened nor given again within 20 hours; then opened and signed again
	srv.Advance(19 * time.Hour)
	a.shipSealKey(ctx)
	if posts.count() != 1 || tpm.opened != 1 {
		t.Fatalf("given again within 20 hours: %d posts, opened %d", posts.count(), tpm.opened)
	}
	srv.Advance(time.Hour + time.Second)
	a.shipSealKey(ctx)
	if k := kept(); k.SignedAt != now() || posts.count() != 2 || tpm.opened != 2 {
		t.Fatalf("signed again after 20 hours: %+v, %d posts, opened %d", k, posts.count(), tpm.opened)
	}

	// A key that can't be had: logged once, tried again in 10 minutes, then given at once
	srv.Advance(20 * time.Hour)
	tpm.err = errors.New("the TPM is busy (the test's)")
	a.shipSealKey(ctx)
	a.shipSealKey(ctx)
	srv.Advance(9 * time.Minute)
	a.shipSealKey(ctx)
	if tpm.opened != 3 || posts.count() != 2 || strings.Count(logs.String(), "the TPM is busy") != 1 {
		t.Fatalf("a key that can't be had: opened %d, %d posts, %s", tpm.opened, posts.count(), logs.String())
	}
	srv.Advance(time.Minute + time.Second)
	a.shipSealKey(ctx)
	if tpm.opened != 4 || strings.Count(logs.String(), "the TPM is busy") != 1 {
		t.Fatalf("tried again after 10 minutes: opened %d, %s", tpm.opened, logs.String())
	}
	tpm.err = nil
	srv.Advance(10*time.Minute + time.Second)
	a.shipSealKey(ctx)
	if k := kept(); k.SignedAt != now() || posts.count() != 3 {
		t.Fatalf("given once it can be had: %+v, %d posts", k, posts.count())
	}

	// Made anew in place of one not wmanager's: logged why, the new key given
	srv.Advance(20 * time.Hour)
	tpm.key, tpm.made, tpm.replaced = rsaDER(t, 2048), true, "its access list lets S-1-5-32-545 use it"
	a.shipSealKey(ctx)
	if k := kept(); k.Key != base64.StdEncoding.EncodeToString(tpm.key) ||
		!strings.Contains(logs.String(), "made anew in the TPM") || !strings.Contains(logs.String(), "S-1-5-32-545") {
		t.Fatalf("a key made anew: %+v, %s", k, logs.String())
	}

	// A key the TPM can't make as asked: tried again only after 20 hours, not each 10 minutes
	srv.Advance(20 * time.Hour)
	tpm.err = fmt.Errorf("%w: another owner (the test's)", ErrSealKeyLasting)
	opened := tpm.opened
	a.shipSealKey(ctx)
	srv.Advance(19 * time.Hour)
	a.shipSealKey(ctx)
	if tpm.opened != opened+1 {
		t.Fatalf("a key the TPM can't make, made again: opened %d after %d", tpm.opened, opened)
	}
	srv.Advance(time.Hour + time.Second)
	tpm.err = nil
	a.shipSealKey(ctx)
	if k := kept(); k.SignedAt != now() || tpm.opened != opened+2 {
		t.Fatalf("tried again after 20 hours: %+v, opened %d", k, tpm.opened)
	}

	// A clock moved back past the wait: tried again at once (none given since the start, as after a restart)
	srv.Advance(20 * time.Hour)
	a.sealGiven = nil
	tpm.err = errors.New("the TPM is busy (the test's)")
	a.shipSealKey(ctx)
	tpm.err = nil
	srv.Advance(-time.Hour)
	a.shipSealKey(ctx)
	if k := kept(); k.SignedAt != now() {
		t.Fatalf("a clock moved back: %+v", k)
	}
	srv.Advance(time.Hour)

	// Refused by the server, or a server without the call: not given again within 20 hours
	for _, code := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusRequestEntityTooLarge} {
		srv.Advance(20 * time.Hour)
		posts.refuse, posts.code = true, code
		n := posts.count()
		a.shipSealKey(ctx)
		srv.Advance(11 * time.Minute)
		a.shipSealKey(ctx)
		if posts.count() != n+1 || !strings.Contains(logs.String(), "a sealing key the server won't take") {
			t.Fatalf("refused (%d): %d posts after %d, %s", code, posts.count(), n, logs.String())
		}
	}
	posts.refuse, posts.code = false, 0
	n := posts.count()

	// The server not reached: tried again in a minute
	srv.Advance(20 * time.Hour)
	posts.fail = true
	a.shipSealKey(ctx)
	a.shipSealKey(ctx)
	if posts.count() != n+1 {
		t.Fatalf("the server not reached, tried again at once: %d posts after %d", posts.count(), n)
	}
	srv.Advance(time.Minute + time.Second)
	posts.fail = false
	a.shipSealKey(ctx)
	if k := kept(); k.SignedAt != now() || posts.count() != n+2 {
		t.Fatalf("given once the server is reached: %+v, %d posts", k, posts.count())
	}

	// The server takes none that doesn't check: signed for another computer, by another, long ago, ahead, of another
	// size, not the agent's standard base64
	sign := func(by *Agent, computer string, key []byte, at time.Time) agentproto.SealKey {
		k := agentproto.SealKey{Key: base64.StdEncoding.EncodeToString(key), SignedAt: at.UTC().Format(agentproto.WireGuardTimeFormat)}
		d := agentproto.SealKeyDigest(computer, k.Key, k.SignedAt)
		sig, err := by.Client.Key.SignDigest(d[:])
		if err != nil {
			t.Fatal(err)
		}
		k.Signature = sig
		return k
	}
	good := kept()
	other := rsaDER(t, 2048)
	for _, c := range []struct {
		name string
		k    agentproto.SealKey
	}{
		{"signed for another computer", sign(a, b.Identity.Computer, other, srv.Now())},
		{"signed by another computer", sign(b, id, other, srv.Now())},
		{"signed 8 days ago", sign(a, id, other, srv.Now().Add(-8*24*time.Hour))},
		{"signed ahead", sign(a, id, other, srv.Now().Add(10*time.Minute))},
		{"RSA-1024", sign(a, id, rsaDER(t, 1024), srv.Now())},
		{"no signature", agentproto.SealKey{Key: base64.StdEncoding.EncodeToString(other), SignedAt: now()}},
	} {
		srv.Advance(time.Second)
		if err := a.Client.SendSealKey(ctx, c.k); client.Status(err) != http.StatusBadRequest {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if k := kept(); k.Key != good.Key || k.SignedAt != good.SignedAt {
		t.Fatalf("a refused key kept: %+v", k)
	}
	// A computer without a TPM's key gives none: nothing asked
	var none Agent
	none.shipSealKey(ctx)
}

// The sealing keys the server passes on are checked against the ids asked: those of another company, of a lost
// computer, of one that gave none, one the server put in a computer's place or gave twice are missing.
func TestSealReceivers(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme, globex := newCompany(t, srv, "Acme"), newCompany(t, srv, "Globex")
	var agents []*Agent
	for _, co := range []*company{acme, acme, acme, acme, globex} {
		x := enrolled(t, co)
		x.Clock, x.Client.Now = srv.Now, srv.Now
		x.Log = slog.New(slog.DiscardHandler)
		agents = append(agents, x)
	}
	a, b, c, d, e := agents[0], agents[1], agents[2], agents[3], agents[4]
	var logs bytes.Buffer
	a.Log = slog.New(slog.NewTextHandler(&logs, nil))
	keys := map[*Agent][]byte{}
	for _, x := range []*Agent{a, b, d, e} { // c gives none
		tpm := &fakeSealKey{key: rsaDER(t, 2048)}
		keys[x], x.SealKey = tpm.key, tpm.open
		x.shipSealKey(ctx)
	}
	srv.SetLost(d.Identity.Computer, "lock")
	idOf := func(xs ...*Agent) []string {
		var out []string
		for _, x := range xs {
			out = append(out, x.Identity.Computer)
		}
		return out
	}
	check := func(ask []string, want []*Agent, missing []string) {
		t.Helper()
		srv.Advance(time.Second) // the same request isn't taken twice at the same time
		got, lacking, err := a.receivers(ctx, ask)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, x := range want {
			r, ok := got[x.Identity.Computer]
			pub, _ := x509.ParsePKIXPublicKey(keys[x])
			if !ok || r.ID != x.Identity.Computer || !r.Key.Equal(pub) {
				t.Fatalf("%s: %+v", x.Identity.Computer, got)
			}
			ids = append(ids, r.ID)
		}
		if len(got) != len(want) || !slices.Equal(lacking, missing) {
			t.Fatalf("asked %v: got %d of %v, missing %v (want %v)", ask, len(got), ids, lacking, missing)
		}
	}
	// Of the company's, and its own: not the lost one's, nor another company's, nor one given none; asked twice, once
	check(idOf(b, c, d, e, b, a), []*Agent{b, a}, idOf(c, d, e))
	if ks := srv.SealKeys(acme.id, b.Identity.Computer); len(ks) != 1 || ks[0].Computer != b.Identity.Computer {
		t.Fatalf("the server passes on more than asked: %d", len(ks))
	}

	// A lost computer seals to none
	srv.SetLost(a.Identity.Computer, "lock")
	check(idOf(b), nil, idOf(b))
	srv.SetLost(a.Identity.Computer, "")

	// A key the server puts in b's place, signed by a's key (a hacked server's, with a computer's key it knows): b
	// missing, and the computer told
	forged := agentproto.SealKey{Key: base64.StdEncoding.EncodeToString(keys[a]), SignedAt: srv.Now().UTC().Format(agentproto.WireGuardTimeFormat)}
	dg := agentproto.SealKeyDigest(b.Identity.Computer, forged.Key, forged.SignedAt)
	forged.Signature, _ = a.Client.Key.SignDigest(dg[:])
	good := srv.SealKeys(acme.id, b.Identity.Computer)[0]
	srv.SetSealKey(b.Identity.Computer, forged)
	check(idOf(b), nil, idOf(b))
	if !strings.Contains(logs.String(), "doesn't check") {
		t.Fatalf("not told: %s", logs.String())
	}
	srv.SetSealKey(b.Identity.Computer, good.SealKey)
	check(idOf(b), []*Agent{b}, nil)

	// Given twice in the server's answer, or one not asked: not taken
	twice := &answering{next: srv.Client.Transport, end: "/seal-keys", body: func() []byte {
		ks := srv.SealKeys(acme.id, idOf(a, b)...)
		j, _ := json.Marshal(struct {
			Keys []agentproto.SignedSealKey `json:"keys"`
		}{[]agentproto.SignedSealKey{ks[0], ks[1], ks[1], ks[0]}})
		return j
	}}
	a.Client.HTTP.Transport = twice
	check(idOf(b), nil, idOf(b))
	unasked := &answering{next: srv.Client.Transport, end: "/seal-keys", body: func() []byte {
		j, _ := json.Marshal(struct {
			Keys []agentproto.SignedSealKey `json:"keys"`
		}{srv.SealKeys(acme.id, a.Identity.Computer)})
		return j
	}}
	a.Client.HTTP.Transport = unasked
	check(idOf(b), nil, idOf(b))
	a.Client.HTTP.Transport = srv.Client.Transport

	// A bad key of b's before its good one in the answer: neither taken
	badFirst := &answering{next: srv.Client.Transport, end: "/seal-keys", body: func() []byte {
		bad := good
		bad.SealKey = forged
		j, _ := json.Marshal(struct {
			Keys []agentproto.SignedSealKey `json:"keys"`
		}{[]agentproto.SignedSealKey{bad, good}})
		return j
	}}
	a.Client.HTTP.Transport = badFirst
	check(idOf(b), nil, idOf(b))
	a.Client.HTTP.Transport = srv.Client.Transport

	// None asked: nothing asked of the server
	if got, missing, err := a.receivers(ctx, nil); err != nil || len(got) != 0 || missing != nil {
		t.Fatalf("none asked: %v %v %v", got, missing, err)
	}
	// Asked for what isn't a list of ids: refused
	many := make([]string, agentproto.MaxSealKeys+1)
	for i := range many {
		many[i] = fmt.Sprintf("%064x", i+1) // each another
	}
	for _, ask := range [][]string{{"not an id"}, {strings.ToUpper(b.Identity.Computer)}} {
		srv.Advance(time.Second)
		if _, _, err := a.receivers(ctx, ask); client.Status(err) != http.StatusBadRequest {
			t.Errorf("asked %.60v: %v", ask, err)
		}
	}
	srv.Advance(time.Second)
	if _, err := a.Client.SealKeys(ctx, many); client.Status(err) != http.StatusBadRequest {
		t.Errorf("more than the most at once, asked of the server: %v", err)
	}
	// More than the most: asked in parts
	asks := &counting{next: srv.Client.Transport, end: "/seal-keys"}
	a.Client.HTTP.Transport = asks
	if got, missing, err := a.receivers(ctx, append(many, b.Identity.Computer)); err != nil || asks.count() != 2 ||
		len(got) != 1 || len(missing) != len(many) {
		t.Errorf("more than the most at once, in parts: %d asks, %d got, %d missing: %v", asks.count(), len(got), len(missing), err)
	}
	a.Client.HTTP.Transport = srv.Client.Transport
	srv.Advance(time.Second)
	if _, _, err := a.receivers(ctx, many[:agentproto.MaxSealKeys]); err != nil {
		t.Errorf("the most at once: %v", err)
	}

	// Signed longer ago than 7 days (b offline that long): not passed on; a, signed again, is
	at, _ := agentproto.ParseWireGuardTime(good.SignedAt)
	srv.Advance(at.Add(agentproto.SealKeyMaxAge - 2*time.Second).Sub(srv.Now()))
	check(idOf(b), []*Agent{b}, nil) // a second later: 7 days less a second
	srv.Advance(2 * time.Second)
	a.Client.HTTP.Transport = srv.Client.Transport
	if ks := srv.SealKeys(acme.id, idOf(a, b)...); len(ks) != 0 {
		t.Fatalf("keys older than 7 days passed on: %d", len(ks))
	}
	a.sealGiven = nil
	a.shipSealKey(ctx)
	check(idOf(a, b), []*Agent{a}, idOf(b))
}

// answering answers the requests to a path's end with its body, as a hacked server would.
type answering struct {
	next http.RoundTripper
	end  string
	body func() []byte
}

func (f *answering) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(r.URL.Path, f.end) {
		return f.next.RoundTrip(r)
	}
	b := f.body()
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b)), Request: r}, nil
}
