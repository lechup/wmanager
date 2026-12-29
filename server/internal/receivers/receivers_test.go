package receivers_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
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
	"github.com/lechup/wmanager/server/internal/safehttp"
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

// failing is a transport whose every request fails.
type failing struct{}

func (failing) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

// A send that fails: neither the server's log nor the error a test returns has the receiver's address (its path is
// the secret of many: a Slack webhook's, an OTLP token), only its host; the panel's message the same.
func TestNoAddressInErrors(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	const secret = "MARKER-SECRET"
	_, hook, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, "Slack", "https://hooks.example.com/services/T0/B0/"+secret,
		[]string{"alert"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	otlp, _, err := receivers.AddOTLP(ctx, e.s, e.admin, e.acme, "OTLP", "https://otlp.example.com/v1/logs?token="+secret, nil,
		[]string{"alert"}, "", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	clock := time.Now()
	sender := &receivers.Sender{Store: e.s, Client: &http.Client{Transport: failing{}}, Log: slog.New(slog.NewTextHandler(&log, nil)),
		Now: func() time.Time { return clock }}
	for id, host := range map[string]string{hook: "hooks.example.com", otlp: "otlp.example.com"} {
		err := sender.SendTest(ctx, e.admin, e.acme, id)
		if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), host) || alerts.ErrorKey(err) != "alerts.err.connect" {
			t.Errorf("the test's error: %v (%s)", err, alerts.ErrorKey(err))
		}
	}
	e.event("alert", "started")
	if err := sender.Send(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "hooks.example.com") || strings.Contains(log.String(), secret) {
		t.Fatalf("the server's log: %s", log.String())
	}
}

// The tests' limit: one a receiver and Max a company within alerts.TestEvery, a receiver removed and added again
// counted (a new id); the tests past it forgotten.
func TestTestLimit(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	h := &hook{}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	clock := time.Now()
	sender := &receivers.Sender{Store: e.s, Client: srv.Client(), Now: func() time.Time { return clock }}
	round := func(i int) error {
		t.Helper()
		_, id, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, "R"+strconv.Itoa(i), srv.URL+"/hook", []string{"alert"}, clock)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := receivers.Remove(ctx, e.s, e.admin, e.acme, id); err != nil {
				t.Fatal(err)
			}
		}()
		return sender.SendTest(ctx, e.admin, e.acme, id)
	}
	for i := range receivers.Max {
		if err := round(i); err != nil {
			t.Fatalf("test %d: %v", i+1, err)
		}
	}
	if err := round(receivers.Max); !errors.Is(err, receivers.ErrTestTooSoon) {
		t.Fatalf("a receiver added, tested and removed past the company's limit: %v", err)
	}
	if len(h.bodies) != receivers.Max {
		t.Fatalf("%d tests sent, want %d", len(h.bodies), receivers.Max)
	}
	clock = clock.Add(alerts.TestEvery + time.Second)
	if err := round(receivers.Max + 1); err != nil {
		t.Fatalf("a test past alerts.TestEvery: %v", err)
	}
	if n := sender.TestsKept(); n != 1 {
		t.Fatalf("%d tests kept, want the newest only", n)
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

// A closed company's receivers get its events up to its event "closed", the last (v1.3, requirement 26c): none while
// that isn't numbered yet, none after it; as before once the company is opened again.
func TestReceiversClosed(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	h := &hook{}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	secret, _, err := receivers.AddWebhook(ctx, e.s, e.admin, e.acme, "SIEM", srv.URL+"/hook", []string{"alert", "company"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h.secret = secret
	sender := &receivers.Sender{Store: e.s, Client: srv.Client(), Now: time.Now}
	kinds := func() []string {
		var out []string
		for _, b := range h.bodies {
			for _, ev := range b.Events {
				out = append(out, ev.Type+"."+ev.Kind)
			}
		}
		return out
	}
	e.event("alert", "started")
	e.exec(`UPDATE companies SET removal_announced_at = now(), removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1`, e.acme)
	e.exec(`UPDATE companies SET closed_at = now() WHERE id = $1`, e.acme)
	e.exec(`SELECT wm_event($1, 'alert', 'ended', '{}')`, e.acme) // (after the closing)
	if err := sender.Send(ctx); err != nil || len(h.bodies) != 0 {
		t.Fatalf("the closed event not numbered yet: %v %v", kinds(), err)
	}
	if _, err := feed.Number(ctx, e.s, e.acme); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := sender.Send(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := kinds(); h.bad || !slices.Equal(got, []string{"alert.started", "company.announced", "company.closed"}) {
		t.Fatalf("closed: bad %v, %v", h.bad, got)
	}
	e.exec(`UPDATE companies SET closed_at = NULL, removal_announced_at = NULL, removal_close_on = NULL WHERE id = $1`, e.acme)
	if _, err := feed.Number(ctx, e.s, e.acme); err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(ctx); err != nil {
		t.Fatal(err)
	}
	if got := kinds(); !slices.Equal(got[3:], []string{"alert.ended", "company.reopened"}) {
		t.Fatalf("opened again: %v", got)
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

// syslogServer is a syslog receiver over TLS with a CA of its own, which wants a client certificate: it keeps the
// messages of each connection, framed as RFC 5425 says.
type syslogServer struct {
	addr, ca string
	mu       sync.Mutex
	clients  *x509.CertPool
	msgs     []string
	certs    []*x509.Certificate // the client certificates seen
}

func newSyslogServer(t *testing.T, maxVersion uint16) *syslogServer {
	t.Helper()
	caPEM, cert := testCA()
	srv := &syslogServer{ca: caPEM, clients: x509.NewCertPool()}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: maxVersion}
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := cfg.Clone()
		c.GetConfigForClient = nil
		srv.mu.Lock()
		c.ClientCAs, c.ClientAuth = srv.clients, tls.RequireAndVerifyClientCert
		srv.mu.Unlock()
		return c, nil
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv.addr = ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				b, _ := io.ReadAll(conn)
				srv.mu.Lock()
				defer srv.mu.Unlock()
				if tc, ok := conn.(*tls.Conn); ok && len(tc.ConnectionState().PeerCertificates) > 0 {
					srv.certs = append(srv.certs, tc.ConnectionState().PeerCertificates[0])
				}
				for len(b) > 0 {
					n, rest, ok := strings.Cut(string(b), " ")
					l, err := strconv.Atoi(n)
					if !ok || err != nil || l > len(rest) {
						srv.msgs = append(srv.msgs, "BAD FRAME: "+string(b))
						return
					}
					srv.msgs = append(srv.msgs, rest[:l])
					b = []byte(rest[l:])
				}
			}()
		}
	}()
	return srv
}

func (s *syslogServer) trust(certPEM string) {
	b, _ := pem.Decode([]byte(certPEM))
	c, _ := x509.ParseCertificate(b.Bytes)
	s.mu.Lock()
	s.clients.AddCert(c)
	s.mu.Unlock()
}

func (s *syslogServer) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.msgs)
}

// A syslog receiver over TLS: checked against its own CA, with a client certificate the server made; each event a
// framed RFC 5424 message with a CEF line; the certificate made anew in one click.
func TestSyslog(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	srv := newSyslogServer(t, 0)
	for field, args := range map[string][3]string{"address": {"siem.example.com", "cef", ""}, "format": {srv.addr, "leef", ""},
		"ca": {srv.addr, "cef", "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----"}} {
		var bad *receivers.BadError
		if _, _, err := receivers.AddSyslog(ctx, e.s, e.admin, e.acme, "SIEM", args[0], args[1], []string{"alert"}, args[2], true, now); !errors.As(err, &bad) ||
			bad.Field != field {
			t.Errorf("a bad %s: %v", field, err)
		}
	}
	id, cert, err := receivers.AddSyslog(ctx, e.s, e.admin, e.acme, "SIEM", srv.addr, "cef", []string{"alert"}, srv.ca, true, now)
	if err != nil || !strings.HasPrefix(cert, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("added: %q %v", cert, err)
	}
	srv.trust(cert)
	list, _ := receivers.List(ctx, e.s, e.admin, e.acme)
	if len(list) != 1 || list[0].Kind != "syslog" || list[0].Format != "cef" || !list[0].HasCA || list[0].ClientCert != cert ||
		list[0].ClientUntil == nil || list[0].ClientUntil.Sub(now) < 364*24*time.Hour {
		t.Fatalf("the list: %+v", list)
	}

	sender := &receivers.Sender{Store: e.s, Dial: (&net.Dialer{}).DialContext, Host: "wm.example.com"}
	e.event("alert", "started")
	e.event("alert", "ended")
	start := time.Now()
	if err := sender.Send(ctx); err != nil {
		t.Fatal(err)
	}
	// A near receiver's read after the handshake is short: not RefusalWait's second
	if took := time.Since(start); took >= receivers.RefusalWait {
		t.Errorf("a delivery took %v", took)
	}
	waitFor := func(n int) []string {
		t.Helper()
		for range 50 {
			if m := srv.got(); len(m) >= n {
				return m
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("got %v", srv.got())
		return nil
	}
	msgs := waitFor(2)
	if !strings.HasPrefix(msgs[0], "<132>1 ") || !strings.Contains(msgs[0], " wm.example.com wmanager - alert - CEF:0|wmanager|wmanager-server|1|alert.started|") ||
		!strings.Contains(msgs[1], "|alert.ended|") || strings.Contains(strings.Join(msgs, ""), "BAD FRAME") {
		t.Fatalf("the messages: %q", msgs)
	}
	if list, _ = receivers.List(ctx, e.s, e.admin, e.acme); list[0].Error != "" || list[0].SentAt == nil {
		t.Fatalf("sent: %+v", list[0])
	}

	// A test; then a new certificate, which the receiver doesn't trust yet: refused
	if err := sender.SendTest(ctx, e.admin, e.acme, id); err != nil {
		t.Fatal(err)
	}
	if m := waitFor(3); !strings.Contains(m[2], "|test.test|") {
		t.Fatalf("the test: %q", m[2])
	}
	if _, err := receivers.RenewCert(ctx, e.s, e.person, e.acme, id, now); !errors.Is(err, receivers.ErrNotAdmin) {
		t.Fatalf("a person's renewal: %v", err)
	}
	cert2, err := receivers.RenewCert(ctx, e.s, e.admin, e.acme, id, now.Add(time.Hour))
	if err != nil || cert2 == cert {
		t.Fatalf("renewed: %v", err)
	}
	e.event("alert", "started")
	if err := sender.Send(ctx); err != nil {
		t.Fatal(err)
	}
	if list, _ = receivers.List(ctx, e.s, e.admin, e.acme); list[0].Error != "alerts.err.clientcert" {
		t.Fatalf("a certificate the receiver doesn't trust: %+v", list[0])
	}
	// Removed: the audit log names its host
	if err := receivers.Remove(ctx, e.s, e.admin, e.acme, id); err != nil {
		t.Fatal(err)
	}
	recs, _, _ := audit.Read(ctx, e.s, store.System, audit.CompanyChain(e.acme))
	if last := recs[len(recs)-1]; last.Entry.Action != "receiver.remove" || last.Entry.Details["host"] != srv.addr ||
		last.Entry.Details["kind"] != "syslog" {
		t.Fatalf("the audit log: %s", last.Raw)
	}
}

// Over TLS 1.2 a receiver refusing the client certificate says so within the handshake: the same refusal; and a short
// address (host:port) is one.
func TestSyslogTLS12(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	srv := newSyslogServer(t, tls.VersionTLS12)
	if _, _, err := receivers.AddSyslog(ctx, e.s, e.admin, e.acme, "Short", "elk:6514", "json", []string{"alert"}, "", false, time.Now()); err != nil {
		t.Fatalf("a short address: %v", err)
	}
	id, _, err := receivers.AddSyslog(ctx, e.s, e.admin, e.acme, "SIEM", srv.addr, "json", []string{"alert"}, srv.ca, true, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sender := &receivers.Sender{Store: e.s, Dial: (&net.Dialer{}).DialContext}
	if err := sender.SendTest(ctx, e.admin, e.acme, id); alerts.ErrorKey(err) != "alerts.err.clientcert" {
		t.Fatalf("a certificate the receiver doesn't trust, over TLS 1.2: %v (%s)", err, alerts.ErrorKey(err))
	}
}

// testCA is a CA of a test receiver's own (PEM) and the certificate it signed for 127.0.0.1.
func testCA() (string, tls.Certificate) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// An OpenTelemetry receiver: OTLP's JSON to its /v1/logs with its headers (their values never listed nor audited), over
// TLS checked against its own CA, with the client certificate it wants; the headers the server sets refused.
func TestOTLP(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	caPEM, cert := testCA()
	type got struct {
		path, auth, ctype, key string
		body                   []byte
	}
	var mu sync.Mutex
	var reqs []got
	status := http.StatusOK
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, got{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), r.Header.Get("X-Api-Key"), b})
		code := status
		mu.Unlock()
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"partialSuccess":{}}`))
	}))
	clients := x509.NewCertPool()
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: clients, ClientAuth: tls.RequireAndVerifyClientCert}
	srv.StartTLS()
	defer srv.Close()

	for _, hs := range []string{"Host: evil", "X-Scope-OrgID: other", "Proxy-Authorization: x", "Authorization", "A: 1\na: 2", "Bad Name: x",
		"X: caf\u00e9"} {
		if _, err := receivers.ParseHeaders(hs); err == nil {
			t.Errorf("headers %q taken", hs)
		}
	}
	hs, err := receivers.ParseHeaders("Authorization: Bearer s3cret-token\n\nX-Api-Key: k\n")
	if err != nil || len(hs) != 2 {
		t.Fatalf("headers: %v %v", hs, err)
	}
	_, clientPEM, err := receivers.AddOTLP(ctx, e.s, e.admin, e.acme, "Collector", srv.URL, hs, []string{"alert"}, caPEM, true, now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(clientPEM))
	c, _ := x509.ParseCertificate(b.Bytes)
	clients.AddCert(c)
	list, _ := receivers.List(ctx, e.s, e.admin, e.acme)
	if len(list) != 1 || list[0].Kind != "otlp" || list[0].URL != srv.URL+"/v1/logs" || strings.Join(list[0].HeaderNames, ",") != "Authorization,X-Api-Key" {
		t.Fatalf("the list: %+v", list)
	}
	recs, _, _ := audit.Read(ctx, e.s, store.System, audit.CompanyChain(e.acme))
	if last := recs[len(recs)-1]; last.Entry.Action != "receiver.add" || strings.Contains(string(last.Raw), "s3cret") ||
		!strings.Contains(string(last.Raw), "X-Api-Key") {
		t.Fatalf("the audit log: %s", last.Raw)
	}

	// A client that may reach 127.0.0.1, as WMANAGER_PRIVATE_TARGETS=allow gives
	clock := time.Now()
	sender := &receivers.Sender{Store: e.s, Client: safehttp.Guard(nil, true), Host: "wm.example.com", Now: func() time.Time { return clock }}
	e.event("alert", "started")
	if err := sender.Send(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 1 || reqs[0].path != "/v1/logs" || reqs[0].auth != "Bearer s3cret-token" || reqs[0].ctype != "application/json" {
		t.Fatalf("the requests: %+v", reqs)
	}
	var body struct {
		ResourceLogs []struct {
			Resource struct {
				Attributes []struct {
					Key   string         `json:"key"`
					Value map[string]any `json:"value"`
				} `json:"attributes"`
			} `json:"resource"`
			ScopeLogs []struct {
				Scope      map[string]any   `json:"scope"`
				LogRecords []map[string]any `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	if err := json.Unmarshal(reqs[0].body, &body); err != nil || len(body.ResourceLogs) != 1 || len(body.ResourceLogs[0].ScopeLogs) != 1 {
		t.Fatalf("the body: %v %s", err, reqs[0].body)
	}
	res := map[string]any{}
	for _, a := range body.ResourceLogs[0].Resource.Attributes {
		res[a.Key] = a.Value["stringValue"]
	}
	rec := body.ResourceLogs[0].ScopeLogs[0].LogRecords
	if res["service.name"] != "wmanager-server" || res["wmanager.company.id"] != e.acme || res["host.name"] != "wm.example.com" || len(rec) != 1 ||
		rec[0]["severityNumber"] != float64(13) || rec[0]["severityText"] != "WARN" {
		t.Fatalf("the body: %s", reqs[0].body)
	}
	if _, ok := rec[0]["timeUnixNano"].(string); !ok {
		t.Fatalf("timeUnixNano isn't a string: %s", reqs[0].body)
	}
	if !strings.Contains(string(reqs[0].body), `{"key":"event.name","value":{"stringValue":"wmanager.alert.started"}}`) ||
		!strings.Contains(string(reqs[0].body), `"body":{"kvlistValue":{"values":[`) {
		t.Fatalf("the record: %s", reqs[0].body)
	}
	if l, _ := receivers.List(ctx, e.s, e.admin, e.acme); l[0].Error != "" || l[0].SentAt == nil {
		t.Fatalf("sent: %+v", l[0])
	}

	// A 400 isn't sent again (OTLP says so): the events passed over, the refusal shown; a 503 is tried again
	send := func() {
		t.Helper()
		mu.Unlock()
		defer mu.Lock()
		clock = clock.Add(2 * time.Minute)
		if err := sender.Send(ctx); err != nil {
			t.Fatal(err)
		}
	}
	status = http.StatusBadRequest
	e.event("alert", "ended")
	send()
	l, _ := receivers.List(ctx, e.s, e.admin, e.acme)
	if l[0].Error != "alerts.err.status:400" || len(reqs) != 2 {
		t.Fatalf("a 400: %+v, %d requests", l[0], len(reqs))
	}
	seq := l[0].Seq
	status = http.StatusServiceUnavailable
	e.event("alert", "started")
	send()
	send()
	if l, _ = receivers.List(ctx, e.s, e.admin, e.acme); l[0].Seq != seq || l[0].Error != "alerts.err.status:503" || len(reqs) != 4 {
		t.Fatalf("a 503: %+v, %d requests", l[0], len(reqs))
	}

	// A key changed: the headers replaced, the receiver going on from its last event; the audit log names them only
	if err := receivers.SetHeaders(ctx, e.s, e.person, e.acme, l[0].ID, nil); !errors.Is(err, receivers.ErrNotAdmin) {
		t.Fatalf("a person's headers: %v", err)
	}
	if err := receivers.SetHeaders(ctx, e.s, e.admin, e.acme, l[0].ID, []receivers.Header{{"Host", "x"}}); err == nil {
		t.Fatal("a Host header taken")
	}
	if err := receivers.SetHeaders(ctx, e.s, e.admin, e.acme, l[0].ID, []receivers.Header{{"X-Api-Key", "n3w-key"}}); err != nil {
		t.Fatal(err)
	}
	status = http.StatusOK
	send()
	if last := reqs[len(reqs)-1]; last.auth != "" || last.key != "n3w-key" {
		t.Fatalf("the new headers: %+v", last)
	}
	if l, _ = receivers.List(ctx, e.s, e.admin, e.acme); l[0].Error != "" || l[0].Seq <= seq || strings.Join(l[0].HeaderNames, ",") != "X-Api-Key" {
		t.Fatalf("after the new headers: %+v", l[0])
	}
	recs, _, _ = audit.Read(ctx, e.s, store.System, audit.CompanyChain(e.acme))
	if last := recs[len(recs)-1]; last.Entry.Action != "receiver.headers" || strings.Contains(string(last.Raw), "n3w-key") {
		t.Fatalf("the audit log: %s", last.Raw)
	}
}
