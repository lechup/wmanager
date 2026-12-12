package receivers_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/feed"
	"github.com/lechup/wmanager/server/internal/receivers"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

type hook struct {
	mu     sync.Mutex
	bodies []receivers.Body
	status int
	secret string
	bad    bool // a signature that didn't check
}

func (h *hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	defer h.mu.Unlock()
	ts, _ := strconv.ParseInt(r.Header.Get(alerts.TimestampHeader), 10, 64)
	if h.secret != "" && r.Header.Get(alerts.SignatureHeader) != alerts.Sign(h.secret, ts, b) {
		h.bad = true
	}
	var body receivers.Body
	if err := json.Unmarshal(b, &body); err == nil {
		h.bodies = append(h.bodies, body)
	}
	if h.status != 0 {
		w.WriteHeader(h.status)
	}
}

type env struct {
	t             *testing.T
	s             *store.Store
	acme          string
	admin, person string
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), sql, args...)
		return err
	}); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

func setup(t *testing.T) *env {
	e := &env{t: t, s: storetest.New(t)}
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &e.acme},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &e.admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &e.person}} {
			if err := tx.QueryRow(context.Background(), q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		_, err := tx.Exec(context.Background(), `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $3, 'admin'), ($2, $3, 'person')`,
			e.admin, e.person, e.acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

// event adds an event of the company and numbers it.
func (e *env) event(typ, kind string) {
	e.t.Helper()
	e.exec(`SELECT wm_event($1, $2, $3, '{"x": 1}')`, e.acme, typ, kind)
	if _, err := feed.Number(context.Background(), e.s, e.acme); err != nil {
		e.t.Fatal(err)
	}
}

func TestReceivers(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	h := &hook{}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	url := srv.URL + "/hook/secret-path"

	// Refused
	if _, _, err := receivers.AddWebhook(ctx, e.s, e.person, e.acme, "SIEM", url, []string{"alert"}, now); !errors.Is(err, receivers.ErrNotAdmin) {
		t.Fatalf("by a person: %v", err)
	}
	for field, args := range map[string][3]string{"name": {" ", url, "alert"}, "url": {"SIEM", "http://example.com", "alert"},
		"types": {"SIEM", url, "secrets"}} {
		var bad *receivers.BadError
		if _, _, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, args[0], args[1], []string{args[2]}, now); !errors.As(err, &bad) || bad.Field != field {
			t.Errorf("a bad %s: %v", field, err)
		}
	}

	// An event before the receiver is added isn't sent to it
	e.event("alert", "started")
	secret, id, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, "SIEM", url, []string{"alert", "audit"}, now)
	if err != nil {
		t.Fatal(err)
	}
	h.secret = secret
	if _, _, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, "siem", url, []string{"alert"}, now); !errors.Is(err, receivers.ErrExists) {
		t.Fatalf("a name taken: %v", err)
	}
	// In the audit log, by its host and the address's hash, not the address
	recs, _, _ := audit.Read(ctx, e.s, store.System, audit.CompanyChain(e.acme))
	last := recs[len(recs)-1]
	if last.Entry.Action != "receiver.add" || strings.Contains(string(last.Raw), "secret-path") || last.Entry.Details["host"] == "" {
		t.Fatalf("the audit entry: %s", last.Raw)
	}

	clock := time.Now()
	sender := &receivers.Sender{Store: e.s, Client: srv.Client(), Now: func() time.Time { return clock }}
	e.event("security", "usb") // not picked
	e.event("alert", "ended")
	// (the audit entry of its adding is an event too, picked: type audit)
	if err := sender.Send(ctx); err != nil {
		t.Fatal(err)
	}
	if h.bad || len(h.bodies) != 1 || h.bodies[0].Type != "wmanager.events" || h.bodies[0].Company.Name != "Acme" {
		t.Fatalf("the POST: bad %v, %+v", h.bad, h.bodies)
	}
	var kinds []string
	for _, ev := range h.bodies[0].Events {
		kinds = append(kinds, ev.Type+"."+ev.Kind)
	}
	if strings.Join(kinds, " ") != "audit.receiver.add alert.ended" {
		t.Fatalf("the events sent: %v", kinds)
	}
	// Nothing new: nothing sent
	if err := sender.Send(ctx); err != nil || len(h.bodies) != 1 {
		t.Fatalf("again: %d %v", len(h.bodies), err)
	}

	// A failure is kept, and tried again
	h.status = http.StatusServiceUnavailable
	e.event("alert", "started")
	if err := sender.Send(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := receivers.List(ctx, e.s, e.admin, e.acme)
	if err != nil || len(list) != 1 || list[0].Error != "alerts.err.status:503" {
		t.Fatalf("the error kept: %+v %v", list, err)
	}
	h.status = 0
	if err := sender.Send(ctx); err != nil || len(h.bodies) != 2 { // not tried again within Retry
		t.Fatalf("tried again too soon: %d %v", len(h.bodies), err)
	}
	clock = clock.Add(receivers.Retry + time.Second)
	if err := sender.Send(ctx); err != nil || len(h.bodies) != 3 || h.bodies[2].Events[0].Kind != "started" {
		t.Fatalf("tried again: %d %v", len(h.bodies), err)
	}
	if list, _ = receivers.List(ctx, e.s, e.admin, e.acme); list[0].Error != "" || list[0].SentAt == nil {
		t.Fatalf("the error ended: %+v", list[0])
	}

	// Events of types it doesn't pick, more than a POST carries, are passed over at once
	got := len(h.bodies)
	for range 150 {
		e.exec(`SELECT wm_event($1, 'security', 'usb', '{}')`, e.acme)
	}
	e.event("alert", "picked")
	if err := sender.Send(ctx); err != nil || len(h.bodies) != got+1 || h.bodies[got].Events[0].Kind != "picked" {
		t.Fatalf("past the events not picked: %d %v", len(h.bodies)-got, err)
	}

	// One further behind than the events kept gets a gap first
	list, _ = receivers.List(ctx, e.s, e.admin, e.acme)
	was := list[0].Seq
	e.event("alert", "ended")
	e.event("alert", "started")
	e.exec(`UPDATE company_events SET added = now() - interval '8 days' WHERE company_id = $1 AND kind = 'ended' AND seq = (SELECT max(seq) - 1 FROM company_events)`, e.acme)
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := feed.Prune(ctx, tx, e.acme, time.Now().Add(-feed.Keep))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(ctx); err != nil {
		t.Fatal(err)
	}
	gap := h.bodies[len(h.bodies)-1].Events
	if len(gap) != 2 || gap[0].Type != "gap" || gap[0].From != was+1 || gap[0].To != was+1 || gap[1].Kind != "started" ||
		gap[1].Seq != was+2 {
		t.Fatalf("the gap: %+v", gap)
	}

	// A test, once a minute
	if err := sender.SendTest(ctx, e.admin, e.acme, id); err != nil {
		t.Fatal(err)
	}
	if tb := h.bodies[len(h.bodies)-1]; !tb.Test || tb.Events[0].Type != "test" {
		t.Fatalf("the test: %+v", tb)
	}
	if err := sender.SendTest(ctx, e.admin, e.acme, id); !errors.Is(err, receivers.ErrTestTooSoon) {
		t.Fatalf("a second test: %v", err)
	}
	if err := sender.SendTest(ctx, e.person, e.acme, id); !errors.Is(err, receivers.ErrNotAdmin) {
		t.Fatalf("a person's test: %v", err)
	}

	// 10 at most, the alerts' webhooks counted
	for i := range 4 {
		if _, _, err := alerts.AddWebhook(ctx, e.s, e.admin, e.acme, url+strconv.Itoa(i), now); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5 {
		if _, _, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, "R"+strconv.Itoa(i), url, []string{"alert"}, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, "R9", url, []string{"alert"}, now); !errors.Is(err, receivers.ErrTooMany) {
		t.Fatalf("an 11th: %v", err)
	}
	if _, _, err := alerts.AddWebhook(ctx, e.s, e.admin, e.acme, url+"x", now); !errors.Is(err, alerts.ErrTooManyReceivers) {
		t.Fatalf("an 11th alerts' webhook: %v", err)
	}

	// Removed
	if err := receivers.Remove(ctx, e.s, e.admin, e.acme, id); err != nil {
		t.Fatal(err)
	}
	if err := receivers.Remove(ctx, e.s, e.admin, e.acme, id); !errors.Is(err, receivers.ErrNone) {
		t.Fatalf("removed twice: %v", err)
	}
}

// Two additions at once don't pass the limit of 10, the alerts' webhooks counted.
func TestLimitSideBySide(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for i := range 8 {
		if _, _, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, "R"+strconv.Itoa(i), "https://r.example.com/in", []string{"alert"}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	errs := make(chan error, 3)
	go func() {
		_, _, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, "X1", "https://r.example.com/in", []string{"alert"}, time.Now())
		errs <- err
	}()
	go func() {
		_, _, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, "X2", "https://r.example.com/in", []string{"alert"}, time.Now())
		errs <- err
	}()
	go func() {
		_, _, err := alerts.AddWebhook(ctx, e.s, e.admin, e.acme, "https://a.example.com/in", time.Now())
		errs <- err
	}()
	ok := 0
	for range 3 {
		if err := <-errs; err == nil {
			ok++
		} else if !errors.Is(err, receivers.ErrTooMany) && !errors.Is(err, alerts.ErrTooManyReceivers) {
			t.Fatal(err)
		}
	}
	if ok != 2 {
		t.Fatalf("%d of 3 added at once past 8, want 2", ok)
	}
}
