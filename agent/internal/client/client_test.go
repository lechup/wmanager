package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/verify"
)

type softSigner struct{ k *ecdsa.PrivateKey }

func (s softSigner) Public() *ecdsa.PublicKey { return &s.k.PublicKey }
func (s softSigner) SignDigest(d []byte) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, s.k, d)
}

// A file comes by its hash, signed for, and is checked against it.
func TestFile(t *testing.T) {
	good := []byte("Write-Output 'hello'\n")
	gh := sha256.Sum256(good)
	var asked []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path+" "+r.Header.Get("Authorization")[:9])
		switch r.URL.Path {
		case "/api/agent/v1/files/" + hex.EncodeToString(gh[:]):
			w.Write(good)
		case "/api/agent/v1/files/" + strings.Repeat("ab", 32):
			w.Write([]byte("not that file"))
		case "/api/agent/v1/files/" + strings.Repeat("ef", 32):
			w.Header().Set("Content-Length", "5000000000") // more than MaxFile: refused before it comes
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"no such file for this computer"}`))
		}
	}))
	defer srv.Close()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c, err := New(srv.URL, softSigner{k})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	ctx := context.Background()

	var b bytes.Buffer
	if n, err := c.File(ctx, hex.EncodeToString(gh[:]), &b); err != nil || n != int64(len(good)) || !bytes.Equal(b.Bytes(), good) {
		t.Fatalf("the file: %d %v %q", n, err, b.String())
	}
	if len(asked) != 1 || !strings.HasSuffix(asked[0], "WM-Agent ") {
		t.Fatalf("not signed: %v", asked)
	}
	if _, err := c.File(ctx, strings.Repeat("ab", 32), &bytes.Buffer{}); !errors.Is(err, ErrFileHash) {
		t.Fatalf("another file sent: %v", err)
	}
	if _, err := c.File(ctx, strings.Repeat("cd", 32), &bytes.Buffer{}); Status(err) != http.StatusNotFound ||
		!strings.Contains(err.Error(), "no such file") {
		t.Fatalf("not found: %v", err)
	}
	if _, err := c.File(ctx, strings.Repeat("ef", 32), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("a file too large: %v", err)
	}
	for _, bad := range []string{"", "AB" + strings.Repeat("ab", 31), strings.Repeat("ab", 31), "../poll"} {
		if _, err := c.File(ctx, bad, &bytes.Buffer{}); err == nil {
			t.Errorf("%q asked for", bad)
		}
	}
	if len(asked) != 4 {
		t.Fatalf("a bad hash was asked for: %v", asked)
	}
	// Up to a size of its use (a job's script; the review of 2026-12-29): one the server says is larger refused before
	// any of it is written, one as large taken
	b.Reset()
	if n, err := c.FileUpTo(ctx, hex.EncodeToString(gh[:]), int64(len(good))-1, &b); !errors.Is(err, ErrFileTooLarge) || n != 0 ||
		b.Len() != 0 || !strings.Contains(err.Error(), fmt.Sprint(len(good))) {
		t.Fatalf("a file larger than its use takes: %d %v, %d written", n, err, b.Len())
	}
	if n, err := c.FileUpTo(ctx, hex.EncodeToString(gh[:]), int64(len(good)), &b); err != nil || !bytes.Equal(b.Bytes(), good) {
		t.Fatalf("a file as large as its use takes: %d %v", n, err)
	}
}

// A poll tells the signed networks the computer is in now, with its power only with networks (v1.4); nothing when
// not told.
func TestPollNetworks(t *testing.T) {
	var asked []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		asked = append(asked, q.Get("networks")+" "+q.Get("mains")+" "+strconv.FormatBool(q.Has("networks")))
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c, err := New(srv.URL, softSigner{k})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	ctx := context.Background()
	office := "3fba6824-e7fc-4543-a054-3f16f66d0167"
	for _, now := range []*agentproto.Now{nil, {Networks: []agentproto.InNetwork{}, Mains: true},
		{Networks: []agentproto.InNetwork{{ID: office, Cable: true}}, Mains: true}, {Networks: []agentproto.InNetwork{{ID: office}}}} {
		if _, err := c.Poll(ctx, 1, verify.Position{}, "", verify.Position{}, -1, -1, -1, nil, now, -1); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"  false", "  true", office + ":cable 1 true", office + ":wifi 0 true"}
	if strings.Join(asked, "|") != strings.Join(want, "|") {
		t.Fatalf("%q", asked)
	}
}

// The link's request (v1.4, part 38c): the server's /healthz, unsigned, from the address given on a connection of its
// own, or as any request; a refusal told as one.
func TestHealth(t *testing.T) {
	var mu sync.Mutex
	var from []string
	healthy := true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		from = append(from, r.URL.Path+" "+r.Header.Get("Authorization")+" "+strings.Split(r.RemoteAddr, ":")[0])
		if !healthy {
			http.Error(w, "database unreachable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok\n"))
	}))
	defer srv.Close()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c, err := New(srv.URL, softSigner{k})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	if err := c.Health(t.Context(), netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	if err := c.Health(t.Context(), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Health(t.Context(), netip.MustParseAddr("192.0.2.1")); err == nil || !strings.Contains(err.Error(), "192.0.2.1") {
		t.Fatalf("from an address the computer hasn't: %v", err)
	}
	healthy = false
	if err := c.Health(t.Context(), netip.Addr{}); Status(err) != http.StatusServiceUnavailable {
		t.Fatalf("unwell: %v", err)
	}
	if len(from) != 3 || from[0] != "/healthz  127.0.0.1" {
		t.Fatalf("asked: %q", from)
	}
}
