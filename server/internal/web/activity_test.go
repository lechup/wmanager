package web

import (
	"bytes"
	"context"
	"crypto/x509"
	jsonv2 "encoding/json/v2"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/store"
)

// A computer's day of activity through the agents' call (v1.5, part 44c-1): kept, then not again (no later one); a
// newer agent's members left out; a day not as the computers give it, or a body past its size refused; another key
// under the computer's id refused.
func TestActivityCall(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme := owner.idOf("Acme")
	pc := newAgent(t, e)
	spki, _ := x509.MarshalPKIXPublicKey(&pc.key.PublicKey)
	var emp string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, $3, 'PC-1')`, pc.id, acme, spki); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, created_at) VALUES ($1, 'Anna', $2) RETURNING replace(id::text, '-', '')`,
			acme, e.clock.now()).Scan(&emp)
	}); err != nil {
		t.Fatal(err)
	}
	call := func(a *fakeAgent, body []byte) (int, string) {
		t.Helper()
		op := "/api/agent/v1/activity"
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+op, bytes.NewReader(body))
		req.Header.Set("Authorization", a.authorization(http.MethodPost, op, e.clock.now(), body))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(b))
	}
	date := e.clock.now().UTC().AddDate(0, 0, -1).Format("2006-01-02")
	send := func(rev, active int64) []byte {
		b, _ := jsonv2.Marshal(agentproto.ActivitySend{Rev: rev, Day: agentproto.ActivityDay{Date: date, Employee: emp, ActiveMs: active,
			Programs: []agentproto.ActivityProgram{{Program: `C:\a.exe`, Ms: active}}}})
		return b
	}
	if code, out := call(pc, send(1, 1000)); code != http.StatusOK || out != `{"kept":true}` {
		t.Fatalf("a day: %d %s", code, out)
	}
	if code, out := call(pc, send(1, 1000)); code != http.StatusOK || out != `{"kept":false}` {
		t.Fatalf("again: %d %s", code, out)
	}
	if code, out := call(pc, []byte(`{"rev":2,"day":{"date":"`+date+`","employee":"`+emp+`","power":{}}}`)); code != http.StatusBadRequest {
		t.Fatalf("a bad day: %d %s", code, out)
	}
	if code, out := call(pc, []byte(`{"rev":3,"day":{"date":"`+date+`","employee":"`+emp+`","active_ms":1000,"newer":[1]},"extra":1}`)); code != http.StatusOK || out != `{"kept":true}` {
		t.Fatalf("a newer agent's members: %d %s", code, out)
	}
	if code, out := call(pc, bytes.Repeat([]byte(" "), agentproto.MaxActivityBody+1)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("past its size: %d %s", code, out)
	}
	stranger := newAgent(t, e)
	forged := stranger.authorization(http.MethodPost, "/api/agent/v1/activity", e.clock.now(), send(4, 1))
	forged = strings.Replace(forged, stranger.id, pc.id, 1)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/api/agent/v1/activity", bytes.NewReader(send(4, 1)))
	req.Header.Set("Authorization", forged)
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("another key under its id:", resp.StatusCode)
	}
	var n int64
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT active_ms FROM activity_days WHERE computer_id = $1`, pc.id).Scan(&n)
	}); err != nil || n != 1000 {
		t.Fatal(n, err)
	}
}
