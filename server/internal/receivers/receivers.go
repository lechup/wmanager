// Package receivers is a company's event receivers (v1.3, requirement 21b; docs/server.md "Event receivers"): places
// its events (package feed) go to, each picking the types it gets, set by its administrators. A webhook gets a POST of
// the events as JSON, signed as the alerts' webhooks are (alerts.Sign); each receiver keeps the last event it got, and
// the next turn sends what follows. One further behind than the events kept gets a gap naming what it missed.
package receivers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/feed"
	"github.com/lechup/wmanager/server/internal/safehttp"
	"github.com/lechup/wmanager/server/internal/store"
)

// Max is the most receivers a company has, the alerts' webhooks of v1.1 counted (decided 2026-12-09).
const Max = alerts.MaxReceivers

// MaxEvents is the most events one POST carries.
const MaxEvents = 100

// Types are the events' types a receiver picks from, in the panel's order.
var Types = []string{feed.Alert, feed.Audit, feed.Security, feed.Computer, feed.Run, feed.Report, feed.Company}

// Receiver is a company's receiver as the panel shows it (never its secret, nor its client certificate's key).
type Receiver struct {
	ID, Kind, Name, URL string
	Format              string // a syslog receiver's: "json" or "cef"
	HasCA               bool   // a syslog receiver checked against its own CA
	ClientCert          string // PEM: the client certificate a syslog receiver is shown ("": none)
	ClientUntil         *time.Time
	HeaderNames         []string // an OpenTelemetry receiver's headers, by their names (never their values)
	Types               []string
	Seq                 int64
	SentAt              *time.Time
	Error               string // the last sending's, as a message of the panel (alerts.ErrorKey)
	ErrorAt             *time.Time
	AddedAt             time.Time
}

// Errors.
var (
	ErrNotAdmin = errors.New("receivers: only the company's administrators set its receivers")
	ErrTooMany  = errors.New("receivers: the company has as many receivers as it may")
	ErrExists   = errors.New("receivers: the company has a receiver of that name")
	ErrNone     = errors.New("receivers: no such receiver")
)

// BadError is a receiver refused for one of its fields: "name", "url", "types".
type BadError struct{ Field string }

func (e *BadError) Error() string { return "receivers: a bad " + e.Field }

func admin(ctx context.Context, tx pgx.Tx, accountID, companyID string) error {
	r, err := chains.Role(ctx, tx, accountID, companyID)
	if err != nil {
		return err
	}
	if r != "admin" {
		return ErrNotAdmin
	}
	return nil
}

// details is what the audit log keeps of a receiver: its host and its address's SHA-256, not the address (whose path
// many receivers take as a secret).
func details(id, kind, name, address string, types []string) map[string]any {
	host := ""
	if u, err := url.Parse(address); err == nil {
		host = u.Host
	}
	h := sha256.Sum256([]byte(address))
	d := map[string]any{"receiver": id, "kind": kind, "name": name, "host": host, "url_sha256": hex.EncodeToString(h[:])}
	if types != nil {
		d["types"] = types
	}
	return d
}

// AddWebhook adds a webhook receiver of the company, for one of its administrators: its secret, shown once, and its
// id. It gets the events from the next one on. In the company's audit log (receiver.add).
func AddWebhook(ctx context.Context, s *store.Store, accountID, companyID, name, address string, types []string, now time.Time) (secret, id string, err error) {
	name = strings.TrimSpace(name)
	if n := len([]rune(name)); n < 1 || n > 100 || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", "", &BadError{"name"}
	}
	if address, err = alerts.CheckWebhook(address); err != nil {
		return "", "", &BadError{"url"}
	}
	types = slices.Compact(slices.Sorted(slices.Values(types)))
	if len(types) == 0 || slices.ContainsFunc(types, func(t string) bool { return !slices.Contains(Types, t) }) {
		return "", "", &BadError{"types"}
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	secret = base64.RawURLEncoding.EncodeToString(b)
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		// One addition at a time per company, the alerts' webhooks' too, so two at once can't both pass Max
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('wmanager.webhooks'), hashtext($1))`, companyID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM receivers WHERE company_id = $1)
		                                 + (SELECT count(*) FROM alert_webhooks WHERE company_id = $1)`, companyID).Scan(&n); err != nil {
			return err
		}
		if n >= Max {
			return ErrTooMany
		}
		// From the next event on: the company's last number given
		err := tx.QueryRow(ctx, `INSERT INTO receivers (company_id, kind, name, url, secret, types, seq, added_at, added_by)
		                         VALUES ($1, 'webhook', $2, $3, $4, $5,
		                                 coalesce((SELECT seq FROM company_event_heads WHERE company_id = $1), 0), $6, $7)
		                         RETURNING id`, companyID, name, address, secret, types, now, accountID).Scan(&id)
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return ErrExists
		}
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "receiver.add",
			details(id, "webhook", name, address, types))
		return err
	})
	if err != nil {
		return "", "", err
	}
	return secret, id, nil
}

// List is the company's receivers, by name, for one of its administrators.
func List(ctx context.Context, s *store.Store, accountID, companyID string) ([]Receiver, error) {
	var out []Receiver
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, kind, name, url, format, ca <> '', client_cert, client_until,
		                                   ARRAY(SELECT h->>'name' FROM jsonb_array_elements(headers) h), types, seq, sent_at,
		                                   error, error_at, added_at FROM receivers
		                            WHERE company_id = $1 ORDER BY lower(name), id`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Receiver, error) {
			var v Receiver
			return v, r.Scan(&v.ID, &v.Kind, &v.Name, &v.URL, &v.Format, &v.HasCA, &v.ClientCert, &v.ClientUntil, &v.HeaderNames,
				&v.Types, &v.Seq, &v.SentAt, &v.Error, &v.ErrorAt, &v.AddedAt)
		})
		return err
	})
	return out, err
}

// Remove removes a receiver of the company, for one of its administrators; in its audit log (receiver.remove).
func Remove(ctx context.Context, s *store.Store, accountID, companyID, id string) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var kind, name, address string
		err := tx.QueryRow(ctx, `DELETE FROM receivers WHERE company_id = $1 AND id::text = $2 RETURNING kind, name, url`,
			companyID, id).Scan(&kind, &name, &address)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNone
		} else if err != nil {
			return err
		}
		if kind == "syslog" {
			address = "tls://" + address // as it was added (AddSyslog)
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "receiver.remove",
			details(id, kind, name, address, nil))
		return err
	})
}

// --- sending

// Body is what a webhook gets: the company and its events (at most MaxEvents), oldest first.
type Body struct {
	Type    string  `json:"type"` // "wmanager.events"
	Test    bool    `json:"test,omitzero"`
	Company Company `json:"company"`
	Events  []Event `json:"events"`
}

// Company is the company of a body's events.
type Company struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Event is one of the company's events as sent: a feed.Event, or a gap (type "gap": the events from From to To are
// no longer kept: the receiver was too far behind).
type Event struct {
	Seq  int64          `json:"seq,omitzero"`
	At   time.Time      `json:"at"`
	Type string         `json:"type"`
	Kind string         `json:"kind,omitzero"`
	Data jsontext.Value `json:"data,omitzero"`
	From int64          `json:"from,omitzero"`
	To   int64          `json:"to,omitzero"`
}

// Sender sends the companies' events to their receivers.
type Sender struct {
	Store  *store.Store
	Client *http.Client // the webhooks' (safehttp.Guard, as the alerts')
	// Dial dials a syslog receiver (safehttp.Dialer: public addresses only, unless the server allows private ones)
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Host is the server's host, which a syslog message names (HOSTNAME, CEF's dvchost); "" none
	Host string
	Log  *slog.Logger
	Now  func() time.Time

	mu        sync.Mutex
	tested    map[string]time.Time   // each receiver's last test, within alerts.TestEvery
	companies map[string][]time.Time // each company's tests within alerts.TestEvery (at most Max)
}

func (s *Sender) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

type target struct {
	id, company, name, url, secret, err string
	kind, format, ca, cert, key         string
	headers                             []byte // an OpenTelemetry receiver's (JSON: its Headers)
	types                               []string
	seq                                 int64
	errorAt                             *time.Time
	// stop, for a closed company's receiver: the number of its event "closed", the last it gets (0 while that isn't
	// numbered yet, or no longer kept: nothing more); AfterOf reads it again with the events
	stop *int64
}

// Workers is how many receivers are sent to at a time: one slow or unreachable holds up no other (as the alerts'
// sending, four at a time).
const Workers = 4

// Retry is how long a receiver that failed waits before it is tried again (not each turn).
const Retry = time.Minute

// MaxBody is the most bytes of events one POST carries (one event at least): a receiver refusing a large body
// (413) isn't stuck on a batch of large audit entries.
const MaxBody = 1 << 20

// Send sends each receiver what follows its last event, at most MaxEvents and MaxBody a receiver a turn, Workers at a
// time; one that failed is tried again after Retry, its error kept as a message of the panel and in the server's log.
// It returns the database's errors only.
func (s *Sender) Send(ctx context.Context) error {
	var targets []target
	if err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT r.id, r.company_id, c.name, r.url, r.secret, r.error, r.error_at, r.types, r.seq,
		                                   r.kind, r.format, r.ca, r.client_cert, r.client_key, r.headers, `+feed.StopSQL+`
		                            FROM receivers r JOIN companies c ON c.id = r.company_id ORDER BY r.company_id, r.added_at, r.id`)
		if err != nil {
			return err
		}
		targets, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (target, error) {
			var t target
			err := r.Scan(&t.id, &t.company, &t.name, &t.url, &t.secret, &t.err, &t.errorAt, &t.types, &t.seq, &t.kind, &t.format,
				&t.ca, &t.cert, &t.key, &t.headers, &t.stop)
			return t, err
		})
		return err
	}); err != nil {
		return err
	}
	now := s.now()
	var mu sync.Mutex
	var errs []error
	work := make(chan target)
	var wg sync.WaitGroup
	for range Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range work {
				if err := s.sendTo(ctx, t); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}
		}()
	}
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		if t.err != "" && t.errorAt != nil && now.Sub(*t.errorAt) < Retry {
			continue
		}
		if t.stop != nil && t.seq >= *t.stop { // a closed company's, its last event sent (v1.3, requirement 26c)
			continue
		}
		work <- t
	}
	close(work)
	wg.Wait()
	return errors.Join(errs...)
}

// sendTo sends a receiver what follows its last event: its types only (the others passed over, up to the newest
// number when fewer than MaxEvents of its types follow), after a gap when it is behind the events kept; a closed
// company's up to its event "closed" only.
func (s *Sender) sendTo(ctx context.Context, t target) error {
	evs, first, top, stop, err := feed.AfterOf(ctx, s.Store, t.company, t.seq, t.types, MaxEvents)
	if err != nil {
		return err
	}
	if stop != nil && t.seq >= *stop { // closed since the receivers were read: its last event sent (no gap told either)
		return nil
	}
	var out []Event
	last := t.seq
	if t.seq < first-1 { // the ones between are no longer kept
		out = append(out, Event{At: s.now().UTC(), Type: "gap", From: t.seq + 1, To: first - 1})
		last = first - 1
	}
	size := 0
	for i, e := range evs {
		if t.kind == "otlp" {
			size += otlpSize(Event{Seq: e.Seq, At: e.At, Type: e.Type, Kind: e.Kind, Data: e.Data})
		} else {
			size += len(e.Data) + 200
		}
		if i > 0 && size > MaxBody { // the rest at the next turn
			evs = evs[:i]
			break
		}
		out = append(out, Event{Seq: e.Seq, At: e.At.UTC(), Type: e.Type, Kind: e.Kind, Data: e.Data})
		last = e.Seq
	}
	if len(evs) < MaxEvents && size <= MaxBody && top > last { // none of its types up to the newest
		last = top
	}
	if last == t.seq {
		return nil
	}
	why := ""
	if len(out) > 0 {
		if err := s.deliver(ctx, t, out, false); err != nil {
			why = alerts.ErrorKey(err)
			var passed *Passed
			if !errors.As(err, &passed) { // tried again at a turn to come; passed over, its error shown
				last = t.seq
			}
			if s.Log != nil {
				s.Log.Warn("events couldn't be sent to a receiver", "company", t.company, "receiver", t.id, "err", err)
			}
		}
	}
	if last == t.seq && why == "" {
		return nil
	}
	return s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var errorAt, sentAt *time.Time
		now := s.now()
		if why != "" {
			errorAt = &now
		} else if len(out) > 0 {
			sentAt = &now
		}
		_, err := tx.Exec(ctx, `UPDATE receivers SET seq = $2, error = $3, error_at = $4, sent_at = coalesce($6, sent_at)
		                        WHERE id = $1 AND seq = $5`, t.id, last, why, errorAt, t.seq, sentAt)
		return err
	})
}

// PostError is a POST to a receiver that didn't go through (alerts.ErrorKey says it as a message of the panel).
type PostError struct{ Err error }

func (e *PostError) Error() string { return "receivers: " + e.Err.Error() }
func (e *PostError) Unwrap() error { return e.Err }

// post sends events to a webhook, signed with its secret.
func (s *Sender) post(ctx context.Context, t target, evs []Event, test bool) error {
	body, err := json.Marshal(Body{Type: "wmanager.events", Test: test, Company: Company{t.company, t.name}, Events: evs})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url, bytes.NewReader(body))
	if err != nil {
		return &PostError{safehttp.NoAddress(err)}
	}
	ts := time.Now().Unix()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "wmanager-server")
	req.Header.Set(alerts.TimestampHeader, strconv.FormatInt(ts, 10))
	req.Header.Set(alerts.SignatureHeader, alerts.Sign(t.secret, ts, body))
	if s.Client == nil {
		return errors.New("receivers: no client for the webhooks")
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return &PostError{safehttp.NoAddress(err)} // (its path is the secret of many)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return &PostError{&alerts.StatusError{Code: resp.StatusCode}}
	}
	return nil
}

// ErrTestTooSoon is a receiver's test within alerts.TestEvery of its last one.
var ErrTestTooSoon = alerts.ErrTestTooSoon

// SendTest sends a receiver an event of the type "test", as one of the company's administrators asks: it doesn't
// count as an event. One a receiver within alerts.TestEvery, and Max a company (a receiver removed and added again
// is a new one: the company's count still holds).
func (s *Sender) SendTest(ctx context.Context, accountID, companyID, id string) error {
	var t target
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT r.id, r.company_id, c.name, r.url, r.secret, r.kind, r.format, r.ca, r.client_cert, r.client_key,
		                                r.headers
		                         FROM receivers r JOIN companies c ON c.id = r.company_id
		                         WHERE r.company_id = $1 AND r.id::text = $2`, companyID, id).
			Scan(&t.id, &t.company, &t.name, &t.url, &t.secret, &t.kind, &t.format, &t.ca, &t.cert, &t.key, &t.headers)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNone
		}
		return err
	})
	if err != nil {
		return err
	}
	now := s.now()
	if !s.mayTest(t.company, id, now) {
		return ErrTestTooSoon
	}
	return s.deliver(ctx, t, []Event{{At: now.UTC(), Type: "test", Kind: "test", Data: jsontext.Value(`{}`)}}, true)
}

// mayTest notes a receiver's test now, when it may go: none of the receiver's within alerts.TestEvery and fewer than
// Max of its company's. The tests past alerts.TestEvery (or ahead of now: the clock set back) are forgotten first.
func (s *Sender) mayTest(companyID, id string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := func(at time.Time) bool { return now.Sub(at) >= alerts.TestEvery || at.After(now) }
	maps.DeleteFunc(s.tested, func(_ string, at time.Time) bool { return old(at) })
	for c, ats := range s.companies {
		if ats = slices.DeleteFunc(ats, old); len(ats) == 0 {
			delete(s.companies, c)
		} else {
			s.companies[c] = ats
		}
	}
	if _, ok := s.tested[id]; ok || len(s.companies[companyID]) >= Max {
		return false
	}
	if s.tested == nil {
		s.tested, s.companies = map[string]time.Time{}, map[string][]time.Time{}
	}
	s.tested[id] = now
	s.companies[companyID] = append(s.companies[companyID], now)
	return true
}

// Loop sends every while, until the context ends.
func (s *Sender) Loop(ctx context.Context, every time.Duration) {
	for {
		if err := s.Send(ctx); err != nil && ctx.Err() == nil && s.Log != nil {
			s.Log.Warn("sending the companies' events to their receivers", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}
