package alerts_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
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
	"github.com/lechup/wmanager/server/internal/mail"
	"github.com/lechup/wmanager/server/internal/safehttp"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// fakeMail keeps what it is given to send, or fails.
type fakeMail struct {
	mu   sync.Mutex
	sent []string // to, subject and body of each
	fail error
}

func (m *fakeMail) Send(_ context.Context, to []string, subject, body string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.sent = append(m.sent, strings.Join(to, ",")+"|"+subject+"|"+body)
	return nil
}

// receiver is a webhook's receiver: it checks each POST's signature with the secret, and keeps the bodies.
type receiver struct {
	mu     sync.Mutex
	secret string
	bodies []alerts.WebhookBody
	answer int
	srv    *httptest.Server
}

func newReceiver(t *testing.T) *receiver {
	rc := &receiver{answer: http.StatusNoContent}
	rc.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts, _ := strconv.ParseInt(r.Header.Get(alerts.TimestampHeader), 10, 64)
		rc.mu.Lock()
		defer rc.mu.Unlock()
		if r.Header.Get(alerts.SignatureHeader) != alerts.Sign(rc.secret, ts, body) || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		if rc.answer/100 == 2 {
			var b alerts.WebhookBody
			if err := json.Unmarshal(body, &b); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			rc.bodies = append(rc.bodies, b)
		}
		w.WriteHeader(rc.answer)
	}))
	t.Cleanup(rc.srv.Close)
	return rc
}

// The sending: a webhook (an administrator's, checked, at most 5, its secret made by the server and never shown or
// logged again) and e-mail addresses get the events that followed their addition, each once, signed; a place that
// fails gets them again at the next turn, and gives up those older than GiveUp; a test goes to either, counting as
// no event.
func TestSend(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin, person string
	pc := strings.Repeat("d", 64)
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &acme},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &person}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $3, 'admin'), ($2, $3, 'person')`,
			admin, person, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'OFFICE-07', $3)`,
			pc, acme, now.Add(-5*24*time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// An event before any place: no one gets it
	if err := alerts.Evaluate(ctx, s, now); err != nil {
		t.Fatal(err)
	}

	// The webhooks: checked, an administrator's, at most 5
	rc := newReceiver(t)
	for _, bad := range []string{"http://hooks.example.com/x", "https://user:pw@hooks.example.com/", "hooks.example.com", "https://h.example.com/#x",
		"https://" + strings.Repeat("a", 500) + ".com"} {
		if _, _, err := alerts.AddWebhook(ctx, s, admin, acme, bad, now); !errors.Is(err, alerts.ErrBadWebhook) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, _, err := alerts.AddWebhook(ctx, s, person, acme, rc.srv.URL, now); !errors.Is(err, alerts.ErrNotAdmin) {
		t.Fatalf("a person's: %v", err)
	}
	id, secret, err := alerts.AddWebhook(ctx, s, admin, acme, " "+rc.srv.URL+"/hook ", now)
	if err != nil || !strings.HasPrefix(secret, "whsec_") || len(secret) != 6+64 {
		t.Fatalf("%q %v", secret, err)
	}
	rc.secret = secret
	var extra []string
	for i := range 4 {
		x, _, err := alerts.AddWebhook(ctx, s, admin, acme, fmt.Sprintf("https://hooks.example.com/%d", i), now)
		if err != nil {
			t.Fatal(err)
		}
		extra = append(extra, x)
	}
	if _, _, err := alerts.AddWebhook(ctx, s, admin, acme, "https://hooks.example.com/6", now); !errors.Is(err, alerts.ErrTooManyWebhooks) {
		t.Fatalf("a sixth: %v", err)
	}
	for _, x := range extra {
		if err := alerts.RemoveWebhook(ctx, s, admin, acme, x); err != nil {
			t.Fatal(err)
		}
	}
	if err := alerts.RemoveWebhook(ctx, s, admin, acme, extra[0]); !errors.Is(err, alerts.ErrNoWebhook) {
		t.Fatalf("removed twice: %v", err)
	}
	hooks, err := alerts.Webhooks(ctx, s, admin, acme)
	if err != nil || len(hooks) != 1 || hooks[0].ID != id || hooks[0].URL != rc.srv.URL+"/hook" {
		t.Fatalf("%+v %v", hooks, err)
	}
	if _, err := alerts.Webhooks(ctx, s, person, acme); !errors.Is(err, alerts.ErrNotAdmin) {
		t.Fatalf("a person's list: %v", err)
	}
	_, _, recs, err := audit.Check(ctx, s, store.Who{Account: admin}, audit.CompanyChain(acme), nil)
	if err != nil || len(recs) != 1+4+4 {
		t.Fatalf("audited: %d %v", len(recs), err)
	}
	for _, r := range recs {
		if b, _ := json.Marshal(r.Entry); strings.Contains(string(b), "whsec_") {
			t.Fatal("a secret in the audit log")
		}
	}

	// The e-mail addresses: checked; given where there were none, they get the events from now on
	set := alerts.Defaults()
	set.Emails, set.Lang = []string{"it@example.com", "IT@example.com", "boss@example.com"}, "pl"
	if err := alerts.SetSettings(ctx, s, admin, acme, set, now); err != nil {
		t.Fatal(err)
	}
	if got, err := alerts.SettingsOf(ctx, s, admin, acme); err != nil || len(got.Emails) != 2 || got.Lang != "pl" {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range [][]string{{"not an address"}, {"Jan <jan@example.com>"}} {
		b := set
		b.Emails = bad
		if err := alerts.SetSettings(ctx, s, admin, acme, b, now); !errors.Is(err, alerts.ErrBadEmails) {
			t.Errorf("%q: %v", bad, err)
		}
	}

	m := &fakeMail{}
	sender := &alerts.Sender{Store: s, Mail: m, Client: safehttp.Guard(rc.srv.Client(), true),
		Text:     func(lang string, a alerts.Alert) string { return lang + ":" + a.Kind + ":" + a.Detail },
		Words:    func(lang, key string, args ...any) string { return key + fmt.Sprintf("%v", args) },
		PanelURL: "https://wm.example.com"}
	if err := sender.Send(ctx, now); err != nil || len(m.sent) != 0 || len(rc.bodies) != 0 {
		t.Fatalf("the old event sent: %v %q %d", err, m.sent, len(rc.bodies))
	}

	// Seen again: the alert ends; both places get its end, once
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET last_contact = $1`, now.Add(time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := alerts.Evaluate(ctx, s, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(m.sent) != 1 || !strings.HasPrefix(m.sent[0], "it@example.com,boss@example.com|alerts.mail.subject[Acme 0 1]|") ||
		!strings.Contains(m.sent[0], "alerts.mail.ended[]\n  OFFICE-07 — pl:off:2026-11-27 (2026-12-02 11:00 UTC)") ||
		!strings.Contains(m.sent[0], "alerts.mail.link[https://wm.example.com/c/"+acme+"/alerts]") {
		t.Fatalf("the e-mail: %q", m.sent)
	}
	if len(rc.bodies) != 1 {
		t.Fatalf("the webhook: %d", len(rc.bodies))
	}
	b := rc.bodies[0]
	if b.Type != "wmanager.alerts" || b.Test || b.Company.ID != acme || b.Company.Name != "Acme" || len(b.Events) != 1 ||
		b.Events[0].Event != "ended" || b.Events[0].Alert.Computer.Name != "OFFICE-07" || b.Events[0].Alert.Kind != "off" ||
		b.Events[0].Alert.Text != "pl:off:2026-11-27" || b.Events[0].Alert.EndedAt == nil {
		t.Fatalf("the webhook's body: %+v", b)
	}
	if err := sender.Send(ctx, now.Add(2*time.Hour)); err != nil || len(m.sent) != 1 || len(rc.bodies) != 1 {
		t.Fatalf("sent twice: %v", err)
	}

	// Both fail: tried again at the next turn, the error kept; past GiveUp, given up
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET last_contact = $1`, now.Add(-10*24*time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	at := now.Add(3 * time.Hour)
	if err := alerts.Evaluate(ctx, s, at); err != nil {
		t.Fatal(err)
	}
	m.fail, rc.answer = errors.New("535 authentication failed"), http.StatusInternalServerError
	if err := sender.Send(ctx, at); err == nil {
		t.Fatal("no error")
	}
	// Kept as messages of the panel: the server's SMTP's own words only in its log
	got, _ := alerts.SettingsOf(ctx, s, admin, acme)
	hooks, _ = alerts.Webhooks(ctx, s, admin, acme)
	if got.EmailError != "alerts.err.mail" || got.EmailErrorAt == nil || hooks[0].Error != "alerts.err.status:500" {
		t.Fatalf("the errors: %q %q", got.EmailError, hooks[0].Error)
	}
	m.fail, rc.answer = nil, http.StatusOK
	if err := sender.Send(ctx, at.Add(5*time.Minute)); err != nil || len(m.sent) != 2 || len(rc.bodies) != 2 || rc.bodies[1].Events[0].Event != "started" {
		t.Fatalf("again: %v %d %d", err, len(m.sent), len(rc.bodies))
	}
	got, _ = alerts.SettingsOf(ctx, s, admin, acme)
	hooks, _ = alerts.Webhooks(ctx, s, admin, acme)
	if got.EmailError != "" || hooks[0].Error != "" {
		t.Fatalf("the errors stay: %q %q", got.EmailError, hooks[0].Error)
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET last_contact = $1`, at)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := alerts.Evaluate(ctx, s, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// The e-mail fails, the webhook gets it; a day on, the e-mail gives it up rather than send it late
	m.fail = errors.New("down")
	if err := sender.Send(ctx, at.Add(2*time.Hour)); err == nil || len(rc.bodies) != 3 {
		t.Fatalf("one fails: %v %d", err, len(rc.bodies))
	}
	m.fail = nil
	if err := sender.Send(ctx, at.Add(time.Hour+alerts.GiveUp+time.Minute)); err != nil || len(m.sent) != 2 || len(rc.bodies) != 3 {
		t.Fatalf("given up: %v %d %d", err, len(m.sent), len(rc.bodies))
	}
	if got, _ := alerts.SettingsOf(ctx, s, admin, acme); got.EmailError != "" {
		t.Fatalf("the error stays: %q", got.EmailError)
	}

	// A mailbox gone: the others got it, not sent again, the refused named
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET last_contact = $1`, at.Add(-10*24*time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	later := at.Add(alerts.GiveUp + 2*time.Hour)
	if err := alerts.Evaluate(ctx, s, later); err != nil {
		t.Fatal(err)
	}
	m.fail = &mail.RefusedError{Refused: []string{"boss@example.com"}}
	if err := sender.Send(ctx, later); err != nil {
		t.Fatalf("partly sent: %v", err)
	}
	m.fail = nil
	if got, _ := alerts.SettingsOf(ctx, s, admin, acme); got.EmailError != "alerts.err.refused:boss@example.com" || len(m.sent) != 2 {
		t.Fatalf("the refused: %q", got.EmailError)
	}
	if err := sender.Send(ctx, later.Add(time.Minute)); err != nil || len(m.sent) != 2 {
		t.Fatalf("sent again: %v %d", err, len(m.sent))
	}
	if k, a := alerts.Message("alerts.err.refused:a@example.com, b@example.com"); k != "alerts.err.refused" || a != "a@example.com, b@example.com" {
		t.Fatalf("%q %q", k, a)
	}

	// Tests: an administrator's, to the e-mail or a webhook, no event; one a minute of a company's, whether it went
	// through or not (what isn't sent at all doesn't count)
	if err := sender.SendTest(ctx, person, acme, "", at); !errors.Is(err, alerts.ErrNotAdmin) {
		t.Fatalf("a person's test: %v", err)
	}
	if err := sender.SendTest(ctx, admin, acme, extra[0], at); !errors.Is(err, alerts.ErrNoWebhook) {
		t.Fatalf("a removed webhook's test: %v", err)
	}
	if err := sender.SendTest(ctx, admin, acme, "", at); err != nil || len(m.sent) != 3 || !strings.Contains(m.sent[2], "alerts.mail.testsubject[Acme]") ||
		!strings.Contains(m.sent[2], "pl:test:") {
		t.Fatalf("the e-mail's test: %v %q", err, m.sent)
	}
	for _, again := range []time.Time{at, at.Add(alerts.TestEvery - time.Second)} {
		if err := sender.SendTest(ctx, admin, acme, id, again); !errors.Is(err, alerts.ErrTestTooSoon) || alerts.ErrorKey(err) != "alerts.err.toosoon" ||
			len(rc.bodies) != 4 {
			t.Fatalf("a test again within a minute: %v %d", err, len(rc.bodies))
		}
	}
	at = at.Add(alerts.TestEvery)
	if err := sender.SendTest(ctx, admin, acme, id, at); err != nil || len(rc.bodies) != 5 || !rc.bodies[4].Test || rc.bodies[4].Events[0].Alert.Kind != "test" {
		t.Fatalf("the webhook's test: %v", err)
	}
	none := &alerts.Sender{Store: s, Text: sender.Text, Words: sender.Words}
	if err := none.SendTest(ctx, admin, acme, "", at); !errors.Is(err, alerts.ErrNoMail) {
		t.Fatalf("no SMTP: %v", err)
	}
	// A guarded client: the loopback refused
	sender.Client = safehttp.Guard(rc.srv.Client(), false)
	at = at.Add(alerts.TestEvery)
	if err := sender.SendTest(ctx, admin, acme, id, at); !errors.Is(err, safehttp.ErrPrivate) || alerts.ErrorKey(err) != "alerts.err.private" ||
		strings.Contains(alerts.ErrorKey(err), "127.0.0.1") {
		t.Fatalf("the loopback: %v", err)
	}
	if err := sender.SendTest(ctx, admin, acme, "", at.Add(time.Second)); !errors.Is(err, alerts.ErrTestTooSoon) || len(m.sent) != 3 {
		t.Fatalf("a test that failed counts: %v", err)
	}
}

// A place far behind (a webhook down, more events than one message carries) holds up no other: each place reads from
// its own last event.
func TestSendEachFromItsOwn(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	pc := strings.Repeat("e", 64)
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`).Scan(&admin); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin')`, admin, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'PC', $3)`, pc, acme, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	dead := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer dead.Close()
	if _, _, err := alerts.AddWebhook(ctx, s, admin, acme, dead.URL, now); err != nil {
		t.Fatal(err)
	}
	// Three messages' worth of events (failed runs) the dead one hasn't got
	events := func(n int, at time.Time) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				WITH a AS (INSERT INTO alerts (company_id, computer_id, computer_name, kind, subject, detail, started_at, ended_at)
				           SELECT $1, $2, 'PC', 'job', 'j' || i || '-' || $4::bigint, 'exit 1', $3, $3 FROM generate_series(1, $5) i RETURNING id)
				INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, $3 FROM a ORDER BY id`,
				acme, pc, at, at.UnixNano(), n)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	events(3*alerts.MaxEvents, now)
	rc := newReceiver(t)
	_, secret, err := alerts.AddWebhook(ctx, s, admin, acme, rc.srv.URL, now)
	if err != nil {
		t.Fatal(err)
	}
	rc.secret = secret
	events(5, now.Add(time.Minute))
	sender := &alerts.Sender{Store: s, Client: safehttp.Guard(rc.srv.Client(), true),
		Text: func(string, alerts.Alert) string { return "" }, Words: func(_, k string, _ ...any) string { return k }}
	if err := sender.Send(ctx, now.Add(2*time.Minute)); err == nil {
		t.Fatal("the dead one: no error")
	}
	if len(rc.bodies) != 1 || len(rc.bodies[0].Events) != 5 {
		t.Fatalf("the new one: %d messages", len(rc.bodies))
	}
}

// A webhook is tried a week (GiveUpWebhook, v1.3), not a day as e-mail: down for two days, it gets the alerts after;
// past the week, they are given up.
func TestWebhookTriesAWeek(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	pc := strings.Repeat("f", 64)
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`).Scan(&admin); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin')`, admin, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'PC', $3)`, pc, acme, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rc := newReceiver(t)
	_, secret, err := alerts.AddWebhook(ctx, s, admin, acme, rc.srv.URL, now)
	if err != nil {
		t.Fatal(err)
	}
	rc.secret = secret
	event := func(name string, at time.Time) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				WITH a AS (INSERT INTO alerts (company_id, computer_id, computer_name, kind, subject, detail, started_at, ended_at)
				           VALUES ($1, $2, 'PC', 'job', $4, 'exit 1', $3, $3) RETURNING id)
				INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, $3 FROM a`, acme, pc, at, name)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	sender := &alerts.Sender{Store: s, Client: safehttp.Guard(rc.srv.Client(), true),
		Text: func(string, alerts.Alert) string { return "" }, Words: func(_, k string, _ ...any) string { return k }}
	event("two-days", now)
	if err := sender.Send(ctx, now.Add(2*24*time.Hour)); err != nil || len(rc.bodies) != 1 || rc.bodies[0].Events[0].Alert.Subject != "two-days" {
		t.Fatalf("two days late: %v %+v", err, rc.bodies)
	}
	event("eight-days", now.Add(time.Hour))
	if err := sender.Send(ctx, now.Add(8*24*time.Hour)); err != nil || len(rc.bodies) != 1 {
		t.Fatalf("eight days late: %v %d", err, len(rc.bodies))
	}
}

// failing is a transport whose every request fails with err.
type failing struct{ err error }

func (f failing) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// A webhook's send that fails: its error (the server's log's, a test's) says the webhook's host, not its address,
// whose path is its secret (Slack's, Teams'); the panel's message the same as before.
func TestWebhookErrorNoAddress(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`).Scan(&admin); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin')`, admin, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	id, _, err := alerts.AddWebhook(ctx, s, admin, acme, "https://hooks.example.com/services/T0/B0/MARKER-SECRET", now)
	if err != nil {
		t.Fatal(err)
	}
	at := now
	for cause, key := range map[error]string{errors.New("connection refused"): "alerts.err.connect", context.DeadlineExceeded: "alerts.err.timeout"} {
		sender := &alerts.Sender{Store: s, Client: &http.Client{Transport: failing{cause}},
			Text:  func(lang string, a alerts.Alert) string { return a.Kind },
			Words: func(lang, key string, args ...any) string { return key }}
		at = at.Add(alerts.TestEvery)
		err := sender.SendTest(ctx, admin, acme, id, at)
		if err == nil || strings.Contains(err.Error(), "MARKER-SECRET") || !strings.Contains(err.Error(), "hooks.example.com") ||
			alerts.ErrorKey(err) != key {
			t.Errorf("%v: %v (%s)", cause, err, alerts.ErrorKey(err))
		}
	}
}
