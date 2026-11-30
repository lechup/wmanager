package agent

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/lechup/wmanager/server/servertest"
)

// The payload's lines go to the company's tenant in Loki through the server: the host and computer labels the
// server's, whatever the batch says; a batch the server won't take put aside; nothing lost while Loki can't be had.
func TestLogsThroughServer(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Outbox = t.TempDir()
	var mu sync.Mutex
	var got []struct {
		tenant string
		body   []byte
	}
	loki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, struct {
			tenant string
			body   []byte
		}{r.Header.Get("X-Scope-OrgID"), b})
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer loki.Close()
	write := func(name, body string) string {
		p := filepath.Join(a.Outbox, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	batch := `{"streams":[{"stream":{"service_name":"wmanager","host":"someone-else","computer":"forged","job":"update","level":"info","extra":"x"},"values":[["1764460800000000000","hello"]]}]}`
	first := write("20261130120000000-update.json", batch)

	// No Loki on the server: kept for later
	a.shipLogs(ctx)
	if _, err := os.Stat(first); err != nil {
		t.Fatal("a batch lost while the server passes none on")
	}
	srv.SetLoki(loki.URL)
	a.shipAt = a.shipAt.AddDate(0, 0, -1)
	bad := write("20261130120001000-jobs.json", `{"streams":[{"stream":{"job":"jobs"},"values":[["not a time","x"]]}]}`)
	a.shipLogs(ctx)
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatal("a batch taken isn't removed")
	}
	if _, err := os.Stat(filepath.Join(a.Outbox, "rejected", filepath.Base(bad))); err != nil {
		t.Fatal("a batch the server won't take isn't put aside")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].tenant != acme.id {
		t.Fatalf("pushed: %d %+v", len(got), got)
	}
	var pushed struct {
		Streams []struct {
			Stream map[string]string `json:"stream"`
			Values [][2]string       `json:"values"`
		} `json:"streams"`
	}
	if err := json.Unmarshal(got[0].body, &pushed); err != nil {
		t.Fatal(err)
	}
	l := pushed.Streams[0].Stream
	if l["host"] != "office-03" || l["computer"] != a.Identity.Computer || l["job"] != "update" || l["extra"] != "" ||
		pushed.Streams[0].Values[0][1] != "hello" {
		t.Fatalf("the labels as passed on: %v", pushed.Streams[0])
	}
}
