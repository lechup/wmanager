package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// The alerts' sending (13b; decided 2026-12-02: e-mail through the server's SMTP, and webhooks, each POST signed with
// HMAC-SHA256 so a receiver knows it is the server's; on an alert's start and end only). Each place sent to keeps the
// last event it got: what follows is sent together, at most MaxEvents at a time, again at the next turn when it
// fails; an event not sent within GiveUp is given up.

const (
	// MaxEvents is the most events one message carries.
	MaxEvents = 100
	// GiveUp is how long an event is tried.
	GiveUp = 24 * time.Hour
	// MaxWebhooks is the most webhooks a company has.
	MaxWebhooks = 5
	// SignatureHeader carries a webhook's signature: sha256= and the hex HMAC-SHA256, with the webhook's secret, of
	// the timestamp (TimestampHeader), a dot, and the body.
	SignatureHeader = "X-Wmanager-Signature"
	// TimestampHeader is when the server sent it, in seconds since 1970 (a receiver refuses an old one: a replay).
	TimestampHeader = "X-Wmanager-Timestamp"
	// Test is the kind of a test's alert.
	Test = "test"
)

// Errors of the webhooks.
var (
	// ErrBadWebhook is a webhook's address that isn't one: https://, a host, without a login, at most 500 characters.
	ErrBadWebhook = errors.New("alerts: a webhook is an https:// address")
	// ErrTooManyWebhooks is a company's webhook past MaxWebhooks.
	ErrTooManyWebhooks = errors.New("alerts: too many webhooks")
	// ErrNoWebhook is a webhook the company doesn't have.
	ErrNoWebhook = errors.New("alerts: no such webhook")
	// ErrNoMail is e-mail asked of a server without SMTP, or for a company without addresses.
	ErrNoMail = errors.New("alerts: no e-mail: the server has no SMTP, or the company no addresses")
)

// Event is an alert's start or end, as sent.
type Event struct {
	Seq   int64
	Ended bool
	At    time.Time
	Alert Alert
}

// Mailer sends an e-mail (mail.Server's Send).
type Mailer interface {
	Send(ctx context.Context, to []string, subject, body string, now time.Time) error
}

// Sender sends the companies' events.
type Sender struct {
	Store  *store.Store
	Mail   Mailer       // nil: the server sends no e-mail
	Client *http.Client // the webhooks' (safehttp.Guard)
	// Text is an alert in words, in a language; Words a message of the e-mail (alerts.mail.*)
	Text     func(lang string, a Alert) string
	Words    func(lang, key string, args ...any) string
	PanelURL string // the panel's address, for the link to the alerts ("": none)
	Log      *slog.Logger
}

// Webhook is a company's webhook as the panel shows it (never its secret).
type Webhook struct {
	ID, URL string
	AddedAt time.Time
	Error   string // why the last sending failed
	ErrorAt *time.Time
}

// CheckWebhook checks a webhook's address as typed: https://host[:port][/path][?query], without a login or a fragment.
func CheckWebhook(address string) (string, error) {
	address = strings.TrimSpace(address)
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || len(address) > 500 ||
		strings.ContainsAny(address, " \t\r\n") {
		return "", ErrBadWebhook
	}
	return address, nil
}

// Webhooks are the company's webhooks, for one of its administrators.
func Webhooks(ctx context.Context, s *store.Store, accountID, companyID string) ([]Webhook, error) {
	var out []Webhook
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, url, added_at, error, error_at FROM alert_webhooks WHERE company_id = $1
		                            ORDER BY added_at, id`, companyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var w Webhook
			if err := rows.Scan(&w.ID, &w.URL, &w.AddedAt, &w.Error, &w.ErrorAt); err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}

// AddWebhook adds a webhook to the company, as one of its administrators asks, with a secret the server makes (the
// panel shows it this once); it gets the events from now on. In the company's audit log, without the secret.
func AddWebhook(ctx context.Context, s *store.Store, accountID, companyID, address string, now time.Time) (id, secret string, err error) {
	if address, err = CheckWebhook(address); err != nil {
		return "", "", err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	secret = "whsec_" + hex.EncodeToString(b)
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM alert_webhooks WHERE company_id = $1`, companyID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxWebhooks {
			return ErrTooManyWebhooks
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO alert_webhooks (company_id, url, secret, seq, added_at, added_by)
			VALUES ($1, $2, $3, (SELECT coalesce(max(seq), 0) FROM alert_events WHERE company_id = $1), $4, $5) RETURNING id`,
			companyID, address, secret, now, accountID).Scan(&id); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "alerts.webhook.add",
			map[string]any{"id": id, "url": address})
		return err
	})
	if err != nil {
		return "", "", err
	}
	return id, secret, nil
}

// RemoveWebhook removes the company's webhook, as one of its administrators asks; in the company's audit log.
func RemoveWebhook(ctx context.Context, s *store.Store, accountID, companyID, id string) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var address string
		err := tx.QueryRow(ctx, `DELETE FROM alert_webhooks WHERE company_id = $1 AND id::text = $2 RETURNING url`, companyID, id).Scan(&address)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoWebhook
		}
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "alerts.webhook.remove",
			map[string]any{"id": id, "url": address})
		return err
	})
}

// destination is where a company's events go: its e-mail addresses (webhook ""), or a webhook; and the last event it
// got.
type destination struct {
	webhook, url, secret string
	emails               []string
	seq                  int64
}

// Send sends each company's events that followed what each place got, to its e-mail addresses (when the server has
// SMTP) and its webhooks.
func (s *Sender) Send(ctx context.Context, now time.Time) error {
	var companies []string
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT company_id FROM alert_settings WHERE emails <> '{}' AND $1
		                            UNION SELECT company_id FROM alert_webhooks ORDER BY 1`, s.Mail != nil)
		if err != nil {
			return err
		}
		companies, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range companies {
		if err := s.sendCompany(ctx, c, now); err != nil {
			errs = append(errs, fmt.Errorf("the alerts of the company %s: %w", c, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Sender) sendCompany(ctx context.Context, companyID string, now time.Time) error {
	var name, lang string
	var dests []destination
	var events []Event
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT name FROM companies WHERE id = $1`, companyID).Scan(&name); err != nil {
			return err
		}
		var em destination
		err := tx.QueryRow(ctx, `SELECT emails, lang, email_seq FROM alert_settings WHERE company_id = $1`, companyID).
			Scan(&em.emails, &lang, &em.seq)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			lang = "en"
		case err != nil:
			return err
		case s.Mail != nil && len(em.emails) > 0:
			dests = append(dests, em)
		}
		rows, err := tx.Query(ctx, `SELECT id, url, secret, seq FROM alert_webhooks WHERE company_id = $1 ORDER BY added_at, id`, companyID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var d destination
			if err := rows.Scan(&d.webhook, &d.url, &d.secret, &d.seq); err != nil {
				rows.Close()
				return err
			}
			dests = append(dests, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil || len(dests) == 0 {
			return err
		}
		from := dests[0].seq
		for _, d := range dests {
			from = min(from, d.seq)
		}
		// The events after the place that got the least, as many as each place may be sent at a time
		rows, err = tx.Query(ctx, `
			SELECT e.seq, e.ended, e.at, a.id, coalesce(a.computer_id, ''), a.computer_name, a.kind, a.subject, a.detail,
			       a.started_at, a.ended_at
			FROM alert_events e JOIN alerts a ON a.id = e.alert_id
			WHERE e.company_id = $1 AND e.seq > $2 ORDER BY e.seq LIMIT $3`, companyID, from, MaxEvents*(1+MaxWebhooks))
		if err != nil {
			return err
		}
		for rows.Next() {
			var e Event
			a := &e.Alert
			if err := rows.Scan(&e.Seq, &e.Ended, &e.At, &a.ID, &a.Computer, &a.ComputerName, &a.Kind, &a.Subject, &a.Detail,
				&a.StartedAt, &a.EndedAt); err != nil {
				rows.Close()
				return err
			}
			events = append(events, e)
		}
		rows.Close()
		return rows.Err()
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range dests {
		var evs []Event
		for _, e := range events {
			if e.Seq > d.seq && len(evs) < MaxEvents {
				evs = append(evs, e)
			}
		}
		if len(evs) == 0 {
			continue
		}
		last, why := evs[len(evs)-1].Seq, ""
		if err := s.deliver(ctx, companyID, name, lang, d, evs, now, false); err != nil {
			why = cut(err.Error(), 300)
			last = d.seq
			for _, e := range evs { // given up: those tried long enough
				if now.Sub(e.At) < GiveUp {
					break
				}
				last = e.Seq
			}
			if s.Log != nil {
				s.Log.Warn("an alert couldn't be sent", "company", companyID, "webhook", d.webhook, "given_up", last > d.seq, "err", err)
			}
			errs = append(errs, err)
		}
		if err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			var errorAt *time.Time
			if why != "" {
				errorAt = &now
			}
			if d.webhook == "" {
				_, err := tx.Exec(ctx, `UPDATE alert_settings SET email_seq = $2, email_error = $3, email_error_at = $4
				                        WHERE company_id = $1 AND email_seq = $5`, companyID, last, why, errorAt, d.seq)
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE alert_webhooks SET seq = $2, error = $3, error_at = $4 WHERE id = $1 AND seq = $5`,
				d.webhook, last, why, errorAt, d.seq)
			return err
		}); err != nil {
			return err
		}
	}
	return errors.Join(errs...)
}

// cut is the text cut to n bytes, at a character's start.
func cut(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// link is the panel's page of the company's alerts, or "".
func (s *Sender) link(companyID string) string {
	if s.PanelURL == "" {
		return ""
	}
	return strings.TrimSuffix(s.PanelURL, "/") + "/c/" + companyID + "/alerts"
}

// deliver sends the events to one place: an e-mail of them, or a webhook's POST.
func (s *Sender) deliver(ctx context.Context, companyID, name, lang string, d destination, evs []Event, now time.Time, test bool) error {
	if d.webhook == "" {
		if s.Mail == nil {
			return ErrNoMail
		}
		subject, body := s.mail(companyID, name, lang, evs, test)
		return s.Mail.Send(ctx, d.emails, subject, body, now)
	}
	return s.post(ctx, companyID, name, lang, d, evs, now, test)
}

// mail is the e-mail of the events: what started, what ended, and the link to the alerts.
func (s *Sender) mail(companyID, name, lang string, evs []Event, test bool) (subject, body string) {
	var started, ended []string
	for _, e := range evs {
		at := e.Alert.StartedAt // when it started, or ended
		if e.Ended && e.Alert.EndedAt != nil {
			at = *e.Alert.EndedAt
		}
		line := "  " + e.Alert.ComputerName + " — " + s.Text(lang, e.Alert) + " (" + at.UTC().Format("2006-01-02 15:04 UTC") + ")"
		if e.Ended {
			ended = append(ended, line)
		} else {
			started = append(started, line)
		}
	}
	if test {
		subject = s.Words(lang, "alerts.mail.testsubject", name)
	} else {
		subject = s.Words(lang, "alerts.mail.subject", name, len(started), len(ended))
	}
	var b strings.Builder
	b.WriteString(s.Words(lang, "alerts.mail.title", name) + "\n\n")
	if len(started) > 0 {
		b.WriteString(s.Words(lang, "alerts.mail.started") + "\n" + strings.Join(started, "\n") + "\n\n")
	}
	if len(ended) > 0 {
		b.WriteString(s.Words(lang, "alerts.mail.ended") + "\n" + strings.Join(ended, "\n") + "\n\n")
	}
	if l := s.link(companyID); l != "" {
		b.WriteString(s.Words(lang, "alerts.mail.link", l) + "\n")
	}
	b.WriteString("-- \n" + s.Words(lang, "alerts.mail.why") + "\n")
	return subject, b.String()
}

// WebhookBody is what a webhook gets: the company, the link to its alerts, and the events.
type WebhookBody struct {
	Type    string         `json:"type"` // wmanager.alerts
	Test    bool           `json:"test,omitempty"`
	Company WebhookCompany `json:"company"`
	Panel   string         `json:"panel,omitempty"`
	Events  []WebhookEvent `json:"events"`
}

// WebhookCompany is the company of a webhook's events.
type WebhookCompany struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// WebhookEvent is an alert's start or end (event: started or ended; a run that failed starts with its end set).
type WebhookEvent struct {
	Seq   int64        `json:"seq"`
	Event string       `json:"event"`
	At    time.Time    `json:"at"`
	Alert WebhookAlert `json:"alert"`
}

// WebhookAlert is the alert of an event, its text in the company's language.
type WebhookAlert struct {
	ID        int64           `json:"id"`
	Computer  WebhookComputer `json:"computer"`
	Kind      string          `json:"kind"`
	Subject   string          `json:"subject"`
	Detail    string          `json:"detail"`
	Text      string          `json:"text"`
	StartedAt time.Time       `json:"started_at"`
	EndedAt   *time.Time      `json:"ended_at"`
}

// WebhookComputer is the computer of an alert.
type WebhookComputer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Sign is the signature of a webhook's body sent at the time (SignatureHeader).
func Sign(secret string, timestamp int64, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(timestamp, 10) + "."))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// post sends the events to a webhook, signed with its secret.
func (s *Sender) post(ctx context.Context, companyID, name, lang string, d destination, evs []Event, now time.Time, test bool) error {
	b := WebhookBody{Type: "wmanager.alerts", Test: test, Company: WebhookCompany{companyID, name}, Panel: s.link(companyID),
		Events: []WebhookEvent{}}
	for _, e := range evs {
		ev := "started"
		if e.Ended {
			ev = "ended"
		}
		a := e.Alert
		b.Events = append(b.Events, WebhookEvent{Seq: e.Seq, Event: ev, At: e.At.UTC(), Alert: WebhookAlert{ID: a.ID,
			Computer: WebhookComputer{a.Computer, a.ComputerName}, Kind: a.Kind, Subject: a.Subject, Detail: a.Detail,
			Text: s.Text(lang, a), StartedAt: a.StartedAt.UTC(), EndedAt: a.EndedAt}})
	}
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	ts := now.Unix()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "wmanager-server")
	req.Header.Set(TimestampHeader, strconv.FormatInt(ts, 10))
	req.Header.Set(SignatureHeader, Sign(d.secret, ts, body))
	c := s.Client
	if c == nil {
		return errors.New("alerts: no client for the webhooks")
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the webhook answered %s", resp.Status)
	}
	return nil
}

// SendTest sends a test's alert to the company's e-mail addresses (webhook "") or a webhook of it, as one of its
// administrators asks: it doesn't count as an event.
func (s *Sender) SendTest(ctx context.Context, accountID, companyID, webhook string, now time.Time) error {
	var name, lang string
	var d destination
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT name FROM companies WHERE id = $1`, companyID).Scan(&name); err != nil {
			return err
		}
		lang = "en"
		if err := tx.QueryRow(ctx, `SELECT emails, lang FROM alert_settings WHERE company_id = $1`, companyID).
			Scan(&d.emails, &lang); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if webhook == "" {
			if s.Mail == nil || len(d.emails) == 0 {
				return ErrNoMail
			}
			return nil
		}
		d.webhook = webhook
		err := tx.QueryRow(ctx, `SELECT url, secret FROM alert_webhooks WHERE company_id = $1 AND id::text = $2`, companyID, webhook).
			Scan(&d.url, &d.secret)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoWebhook
		}
		return err
	})
	if err != nil {
		return err
	}
	ev := Event{At: now, Alert: Alert{Computer: strings.Repeat("0", 64), ComputerName: "TEST", Kind: Test, StartedAt: now}}
	return s.deliver(ctx, companyID, name, lang, d, []Event{ev}, now, true)
}
