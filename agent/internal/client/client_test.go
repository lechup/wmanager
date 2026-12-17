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
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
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
