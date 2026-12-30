package agentapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

const testServer = "https://wm.example.com"

// testComputer is an enrolled computer with a software key.
type testComputer struct {
	key *ecdsa.PrivateKey
	id  string
	n   int64
}

// enrolled keeps n computers of a company, with their keys.
func enrolled(t *testing.T, s *store.Store, n int) []*testComputer {
	t.Helper()
	ctx := context.Background()
	var company string
	var out []*testComputer
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&company); err != nil {
			return err
		}
		for i := range n {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return err
			}
			spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
			c := &testComputer{key: k, id: computers.ID(spki)}
			if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, $3, $4)`,
				c.id, company, spki, "PC-"+strconv.Itoa(i)); err != nil {
				return err
			}
			out = append(out, c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// authorization signs a request of the computer's (sig nil: the signature of another body, one that doesn't check).
func (c *testComputer) authorization(method, path string, body []byte, good bool) string {
	c.n++
	ts := time.Now().Add(time.Duration(c.n)).UTC().Format(time.RFC3339Nano)
	if !good {
		body = append(body, 'x')
	}
	d := agentproto.RequestDigest(testServer, method, path, ts, body)
	sig, _ := ecdsa.SignASN1(rand.Reader, c.key, d[:])
	return "WM-Agent id=" + c.id + ", time=" + ts + ", sig=" + base64.StdEncoding.EncodeToString(sig)
}

func uploadAPI(t *testing.T, s *store.Store) (*API, *httptest.Server) {
	t.Helper()
	a := &API{Store: s, Auth: auth.New(s), Log: slog.New(slog.DiscardHandler), PublicURL: func() string { return testServer },
		ClientAddr: func(r *http.Request) string { return r.Header.Get("X-Test-Address") }}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return a, srv
}

func post(t *testing.T, srv *httptest.Server, path, addr, authz string, body io.Reader, length int64) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+Prefix+path, body)
	req.ContentLength = length
	req.Header.Set("Authorization", authz)
	req.Header.Set("X-Test-Address", addr)
	resp, err := srv.Client().Do(req)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

// An upload whose body never comes, of one known computer's id with a signature that doesn't check, holds one of the
// server's places, not all of them: the computer's other uploads are refused while it is under way, and another
// computer's inventory is still taken.
func TestUploadPlaces(t *testing.T) {
	s := storetest.New(t)
	pcs := enrolled(t, s, 2)
	a, srv := uploadAPI(t, s)
	path := Prefix + "inventory"
	held := func() int {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.reports
	}
	pr, pw := io.Pipe()
	defer pw.CloseWithError(io.ErrUnexpectedEOF)
	authz := pcs[0].authorization(http.MethodPost, path, nil, false)
	go post(t, srv, "inventory", "198.51.100.1", authz, pr, 1000)
	for deadline := time.Now().Add(10 * time.Second); held() != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("an upload whose body doesn't come: %d places held, want 1", held())
		}
	}
	// The same computer's uploads while it is under way: refused, taking no place. (Their bodies whole and signed:
	// for a body not read, smaller than its 256 KB, net/http's server waits for the rest before it answers.)
	body := []byte(`{"version":1,"inventory":{"system":{}}}`)
	for i := range MaxReports {
		if code := post(t, srv, "inventory", "198.51.100.1", pcs[0].authorization(http.MethodPost, path, body, true), bytes.NewReader(body),
			int64(len(body))); code != http.StatusTooManyRequests {
			t.Fatalf("upload %d of a computer with one under way: %d, want 429", i+2, code)
		}
	}
	if n := held(); n != 1 {
		t.Fatalf("%d places held, want 1", n)
	}
	if code := post(t, srv, "inventory", "203.0.113.5", pcs[1].authorization(http.MethodPost, path, body, true), bytes.NewReader(body),
		int64(len(body))); code != http.StatusOK {
		t.Fatalf("another computer's inventory: %d, want 200", code)
	}
}

// An address whose uploads' signatures failed FailedUploads times this minute is refused before anything is read, a
// good signature too; another address isn't. Bodies cut short (a slow link's) aren't counted.
func TestFailedUploads(t *testing.T) {
	s := storetest.New(t)
	pcs := enrolled(t, s, 1)
	a, srv := uploadAPI(t, s)
	path := Prefix + "inventory"
	body := []byte(`{"version":1,"inventory":{"system":{}}}`)
	for i := range FailedUploads {
		if code := post(t, srv, "inventory", "198.51.100.1", pcs[0].authorization(http.MethodPost, path, body, false), bytes.NewReader(body),
			int64(len(body))); code != http.StatusUnauthorized {
			t.Fatalf("a bad signature %d: %d", i+1, code)
		}
	}
	if code := post(t, srv, "inventory", "198.51.100.1", pcs[0].authorization(http.MethodPost, path, body, true), bytes.NewReader(body),
		int64(len(body))); code != http.StatusTooManyRequests {
		t.Fatalf("past the limit: %d, want 429", code)
	}
	if code := post(t, srv, "inventory", "203.0.113.5", pcs[0].authorization(http.MethodPost, path, body, true), bytes.NewReader(body),
		int64(len(body))); code != http.StatusOK {
		t.Fatalf("from another address: %d, want 200", code)
	}
	for range FailedUploads + 1 {
		post(t, srv, "inventory", "198.51.100.2", pcs[0].authorization(http.MethodPost, path, body, true), bytes.NewReader(body[:10]),
			int64(len(body)))
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) { // (their handlers' ends)
		a.mu.Lock()
		held := a.reports
		a.mu.Unlock()
		if held == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d places held", held)
		}
	}
	if code := post(t, srv, "inventory", "198.51.100.2", pcs[0].authorization(http.MethodPost, path, body, true), bytes.NewReader(body),
		int64(len(body))); code != http.StatusOK {
		t.Fatalf("after bodies cut short: %d, want 200", code)
	}
}
