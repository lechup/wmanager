package agentapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/notify"
	"github.com/lechup/wmanager/server/internal/releases"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// A poll waiting longer than the server's ReadTimeout (whose passing ends the request's context) still gets its
// answer when its wait is over.
func TestPollPastReadTimeout(t *testing.T) {
	s := storetest.New(t)
	pc := enrolled(t, s, 1)[0]
	a := &API{Store: s, Auth: auth.New(s), Log: slog.New(slog.DiscardHandler), Hub: &notify.Hub{},
		PublicURL: func() string { return testServer }, PollFor: func() time.Duration { return time.Second }}
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.Config.ReadTimeout = 200 * time.Millisecond
	srv.Start()
	defer srv.Close()
	path := Prefix + "poll?lists=0&admins=0&serial=0"
	req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	req.Header.Set("Authorization", pc.authorization(http.MethodGet, path, nil, true))
	began := time.Now()
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var n news
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &n) != nil || n.Time.IsZero() {
		t.Fatalf("after %v: %d %q, want 200 and the news", time.Since(began).Round(time.Millisecond), resp.StatusCode, raw)
	}
	if d := time.Since(began); d < time.Second {
		t.Fatalf("answered after %v, before its wait", d)
	}
}

// A release's file read slowly, for longer than the server's ReadTimeout and WriteTimeout, comes whole: each part is
// read from the database with the request's context, which the ReadTimeout's passing would end, and the write
// deadline is moved on after each part. It takes one of the computer's places for files being sent, as a file of the
// state does: past MaxSends at once, 429.
func TestReleasePastTimeouts(t *testing.T) {
	s := storetest.New(t)
	pc := enrolled(t, s, 1)[0]
	const parts = 12 // more than the connection's buffers hold
	want := bytes.Repeat([]byte("wmanager"), parts*releases.PartSize/8)
	ctx := context.Background()
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO releases (tag, prerelease, published_at, sums, sig, cert, cert_hash, fetched_at)
		                           VALUES ('v9.9.9', false, now(), '', '', '', $1, now())`, strings.Repeat("0", 64)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO release_files (tag, name, sha256, size, parts) VALUES ('v9.9.9', 'wmanager-agent.exe', $1, $2, $3)`,
			strings.Repeat("0", 64), len(want), parts); err != nil {
			return err
		}
		for n := range parts {
			if _, err := tx.Exec(ctx, `INSERT INTO release_file_parts (tag, name, n, data) VALUES ('v9.9.9', 'wmanager-agent.exe', $1, $2)`,
				n, want[n*releases.PartSize:(n+1)*releases.PartSize]); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a := &API{Store: s, Auth: auth.New(s), Log: slog.New(slog.DiscardHandler), PublicURL: func() string { return testServer }}
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.Config.ReadTimeout = 200 * time.Millisecond
	srv.Config.WriteTimeout = 300 * time.Millisecond
	srv.Start()
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if tc, ok := c.(*net.TCPConn); ok {
			tc.SetReadBuffer(8 << 10) // read slowly: the server's writes wait
		}
		return c, err
	}}}
	path := Prefix + "releases/v9.9.9/wmanager-agent.exe"
	get := func() *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Authorization", pc.authorization(http.MethodGet, path, nil, true))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	var held []*http.Response
	for range MaxSends { // their answers begun, the most of them still to read: their places held
		held = append(held, get())
	}
	if resp := get(); resp.StatusCode != http.StatusTooManyRequests {
		resp.Body.Close()
		t.Fatalf("a release's file past the computer's places: %d, want 429", resp.StatusCode)
	}
	time.Sleep(500 * time.Millisecond) // past both timeouts before the most of them is read
	for _, resp := range held {
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%d, %d of %d bytes, %v", resp.StatusCode, len(got), len(want), err)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) { // (the handlers' ends)
		a.mu.Lock()
		sending := a.sending
		a.mu.Unlock()
		if sending == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d places still held", sending)
		}
	}
}
