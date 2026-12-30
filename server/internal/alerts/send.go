package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/mail"
	"github.com/lechup/wmanager/server/internal/safehttp"
	"github.com/lechup/wmanager/server/internal/store"
)

// The alerts' sending (13b; decided 2026-12-02: e-mail through the server's SMTP, and webhooks, each POST signed with
// HMAC-SHA256 so a receiver knows it is the server's; on an alert's start and end only). Each place sent to keeps the
// last event it got: what follows is sent together, at most MaxEvents at a time, again at the next turn when it
// fails; an event not sent within GiveUp is given up.

const (
	// MaxEvents is the most events one message carries.
	MaxEvents = 100
	// GiveUp is how long an event is tried by e-mail; GiveUpWebhook by a webhook (v1.3: as long as the company's
	// events are kept for the receivers, decided 2026-12-09).
	GiveUp        = 24 * time.Hour
	GiveUpWebhook = 7 * 24 * time.Hour
	// MaxReceivers is the most receivers of a company's events, these webhooks and its event receivers (v1.3).
	MaxReceivers = 10
	// MaxWebhooks is the most webhooks a company has.
	MaxWebhooks = 5
	// SignatureHeader carries a webhook's signature: sha256= and the hex HMAC-SHA256, with the webhook's secret, of
	// the timestamp (TimestampHeader), a dot, and the body.
	SignatureHeader = "X-Wmanager-Signature"
	// TimestampHeader is when the server sent it, in seconds since 1970 (a receiver refuses an old one: a replay).
	TimestampHeader = "X-Wmanager-Timestamp"
	// Test is the kind of a test's alert.
	Test = "test"
	// TestEvery is how often a company's test may go (SendTest): once a minute, so that the panel can't make the
	// server send its e-mail or POSTs one after another.
	TestEvery = time.Minute
)

// Errors of the webhooks.
var (
	// ErrBadWebhook is a webhook's address that isn't one: https://, a host, without a login, at most 500 characters.
	ErrBadWebhook = errors.New("alerts: a webhook is an https:// address")
	// ErrTooManyWebhooks is a company's webhook past MaxWebhooks.
	ErrTooManyWebhooks = errors.New("alerts: too many webhooks")
	// ErrTooManyReceivers is a company's webhook past MaxReceivers, its event receivers counted (v1.3).
	ErrTooManyReceivers = errors.New("alerts: as many receivers of the company's events as it may have")
	// ErrNoWebhook is a webhook the company doesn't have.
	ErrNoWebhook = errors.New("alerts: no such webhook")
	// ErrNoMail is e-mail asked of a server without SMTP, or for a company without addresses.
	ErrNoMail = errors.New("alerts: no e-mail: the server has no SMTP, or the company no addresses")
	// ErrTestTooSoon is a test asked within TestEvery of the company's last one.
	ErrTestTooSoon = errors.New("alerts: a test went less than a minute ago")
	// ErrClientCert is a syslog receiver ending the connection, or sending an alert, right after the handshake: most
	// often a client certificate it doesn't trust, or none where it wants one (v1.3, 21c).
	ErrClientCert = errors.New("the receiver ended the connection after the handshake: does it take the client certificate?")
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

	mu     sync.Mutex
	tested map[string]time.Time // when each company's last test went (SendTest), within TestEvery
}

// Webhook is a company's webhook as the panel shows it (never its secret).
type Webhook struct {
	ID, URL string
	AddedAt time.Time
	Error   string // why the last sending failed (ErrorKey; Message splits it)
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
		// One addition at a time per company, so two at once can't both pass MaxWebhooks
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('wmanager.webhooks'), hashtext($1))`, companyID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM alert_webhooks WHERE company_id = $1`, companyID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxWebhooks {
			return ErrTooManyWebhooks
		}
		// (10 receivers of the company's events at most, these counted: v1.3)
		var all int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM receivers WHERE company_id = $1`, companyID).Scan(&all); err != nil {
			return err
		}
		if n+all >= MaxReceivers {
			return ErrTooManyReceivers
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO alert_webhooks (company_id, url, secret, seq, added_at, added_by)
			VALUES ($1, $2, $3, (SELECT coalesce(max(seq), 0) FROM alert_events WHERE company_id = $1), $4, $5) RETURNING id`,
			companyID, address, secret, now, accountID).Scan(&id); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "alerts.webhook.add",
			webhookDetails(id, address))
		return err
	})
	if err != nil {
		return "", "", err
	}
	return id, secret, nil
}

// webhookDetails is what the audit log keeps of a webhook (v1.3): its host and its address's SHA-256, not the address,
// whose path is a secret of many receivers' (Slack's, Teams') and which the event receivers pass on with the entry.
func webhookDetails(id, address string) map[string]any {
	host := ""
	if u, err := url.Parse(address); err == nil {
		host = u.Host
	}
	h := sha256.Sum256([]byte(address))
	return map[string]any{"id": id, "host": host, "url_sha256": hex.EncodeToString(h[:])}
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
			webhookDetails(id, address))
		return err
	})
}

// destination is where a company's events go: its e-mail addresses (webhook ""), or a webhook; the last event it
// got, and its last error.
type destination struct {
	webhook, url, secret string
	emails               []string
	seq                  int64
	err                  string
}

// Companies is how many companies' events are sent at a time.
const Companies = 4

// Send sends each company's events that followed what each place got, to its e-mail addresses (when the server has
// SMTP) and its webhooks; Companies companies at a time, so a place that is slow to answer holds up few others.
func (s *Sender) Send(ctx context.Context, now time.Time) error {
	var companies []string
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// (not a closed company's, which its members can't open: v1.3, requirement 26c)
		rows, err := tx.Query(ctx, `SELECT p.company_id FROM (SELECT company_id FROM alert_settings WHERE emails <> '{}' AND $1
		                                                    UNION SELECT company_id FROM alert_webhooks) p
		                            JOIN companies c ON c.id = p.company_id WHERE c.closed_at IS NULL ORDER BY 1`, s.Mail != nil)
		if err != nil {
			return err
		}
		companies, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var errs []error
	work := make(chan string)
	var wg sync.WaitGroup
	for range min(Companies, len(companies)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range work {
				if err := s.sendCompany(ctx, c, now); err != nil {
					mu.Lock()
					errs = append(errs, fmt.Errorf("the alerts of the company %s: %w", c, err))
					mu.Unlock()
				}
			}
		}()
	}
	for _, c := range companies {
		work <- c
	}
	close(work)
	wg.Wait()
	return errors.Join(errs...)
}

// sendCompany sends the company's events to each of its places, from the place's own last one: what is older than
// GiveUp is given up first (a place that failed for a day, or e-mail the server sends only from now on), then at
// most MaxEvents go together. A failure is tried again at the next turn, its error kept as a message of the panel
// (ErrorKey; the error itself in the server's log).
func (s *Sender) sendCompany(ctx context.Context, companyID string, now time.Time) error {
	var name, lang string
	var dests []destination
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT name FROM companies WHERE id = $1`, companyID).Scan(&name); err != nil {
			return err
		}
		var em destination
		err := tx.QueryRow(ctx, `SELECT emails, lang, email_seq, email_error FROM alert_settings WHERE company_id = $1`, companyID).
			Scan(&em.emails, &lang, &em.seq, &em.err)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			lang = "en"
		case err != nil:
			return err
		case s.Mail != nil && len(em.emails) > 0:
			dests = append(dests, em)
		}
		rows, err := tx.Query(ctx, `SELECT id, url, secret, seq, error FROM alert_webhooks WHERE company_id = $1 ORDER BY added_at, id`,
			companyID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var d destination
			if err := rows.Scan(&d.webhook, &d.url, &d.secret, &d.seq, &d.err); err != nil {
				rows.Close()
				return err
			}
			dests = append(dests, d)
		}
		rows.Close()
		return rows.Err()
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range dests {
		giveUp := GiveUp
		if d.webhook != "" {
			giveUp = GiveUpWebhook
		}
		from, evs, err := s.eventsFor(ctx, companyID, d.seq, now, giveUp)
		if err != nil {
			return err
		}
		if from > d.seq && s.Log != nil {
			s.Log.Warn("alerts given up: not sent in time", "company", companyID, "webhook", d.webhook, "up_to", from)
		}
		last, why := from, ""
		if len(evs) > 0 {
			err := s.deliver(ctx, companyID, name, lang, d, evs, now, false)
			var re *mail.RefusedError
			switch {
			case err == nil:
				last = evs[len(evs)-1].Seq
			case errors.As(err, &re) && !re.All: // sent to the others: the refused named, not sent again
				last, why = evs[len(evs)-1].Seq, ErrorKey(err)
			default:
				why = ErrorKey(err)
				errs = append(errs, err)
			}
			if err != nil && s.Log != nil {
				s.Log.Warn("an alert couldn't be sent", "company", companyID, "webhook", d.webhook, "err", err)
			}
		}
		if last == d.seq && why == d.err {
			continue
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

// eventsFor is the company's events after the place's last one: from what it would get after those given up (older
// than giveUp: the events of a company are in the order of their time), at most MaxEvents.
func (s *Sender) eventsFor(ctx context.Context, companyID string, after int64, now time.Time, giveUp time.Duration) (int64, []Event, error) {
	var events []Event
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var old *int64
		if err := tx.QueryRow(ctx, `SELECT max(seq) FROM alert_events WHERE company_id = $1 AND seq > $2 AND at < $3`,
			companyID, after, now.Add(-giveUp)).Scan(&old); err != nil {
			return err
		}
		if old != nil {
			after = *old
		}
		rows, err := tx.Query(ctx, `
			SELECT e.seq, e.ended, e.at, a.id, coalesce(a.computer_id, ''), a.computer_name, coalesce(a.network_id::text, ''),
			       a.network_name, a.device_name, a.kind, a.subject, a.detail, a.started_at, a.ended_at
			FROM alert_events e JOIN alerts a ON a.id = e.alert_id
			WHERE e.company_id = $1 AND e.seq > $2 ORDER BY e.seq LIMIT $3`, companyID, after, MaxEvents)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Event
			a := &e.Alert
			if err := rows.Scan(&e.Seq, &e.Ended, &e.At, &a.ID, &a.Computer, &a.ComputerName, &a.Network, &a.NetworkName, &a.DeviceName,
				&a.Kind, &a.Subject, &a.Detail, &a.StartedAt, &a.EndedAt); err != nil {
				return err
			}
			events = append(events, e)
		}
		return rows.Err()
	})
	return after, events, err
}

// errMail is an error of the server's SMTP (its detail is the server's, not the company's).
var errMail = errors.New("the e-mail couldn't be sent")

// StatusError is a webhook's answer other than 2xx.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("the webhook answered %d", e.Code) }

// ErrorKey is a sending's error as a message of the panel (alerts.err.*, what it names after a colon): what a
// company's administrators may see of it, without the server's own (its SMTP server, the addresses names resolve to
// in its network); the error itself goes to the server's log.
func ErrorKey(err error) string {
	var re *mail.RefusedError
	var se *StatusError
	var ce *tls.CertificateVerificationError
	var de *net.DNSError
	var ne net.Error
	switch {
	case errors.As(err, &re):
		return "alerts.err.refused:" + strings.Join(re.Refused, ", ")
	case errors.Is(err, ErrNoMail):
		return "alerts.err.nomail"
	case errors.Is(err, ErrTestTooSoon):
		return "alerts.err.toosoon"
	case errors.Is(err, ErrClientCert):
		return "alerts.err.clientcert"
	case errors.Is(err, errMail):
		return "alerts.err.mail"
	case errors.As(err, &se):
		return "alerts.err.status:" + strconv.Itoa(se.Code)
	case errors.Is(err, safehttp.ErrPrivate):
		return "alerts.err.private"
	case errors.As(err, &ce):
		return "alerts.err.tls"
	case errors.As(err, &de):
		return "alerts.err.dns"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "alerts.err.timeout"
	}
	return "alerts.err.connect"
}

// Message splits a kept error (ErrorKey) into its message's key and what it names ("" for none).
func Message(kept string) (key, arg string) {
	key, arg, _ = strings.Cut(kept, ":")
	return key, arg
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
		err := s.Mail.Send(ctx, d.emails, subject, body, now)
		var re *mail.RefusedError
		if err != nil && !errors.As(err, &re) {
			return fmt.Errorf("%w: %w", errMail, err)
		}
		return err
	}
	return s.post(ctx, companyID, name, lang, d, evs, now, test)
}

// oneLine is a text on one line: a computer's name and an alert's detail are the computer's own words, so they could
// otherwise make lines of the e-mail of their own.
func oneLine(t string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, t)
}

// mail is the e-mail of the events: what started, what ended, and the link to the alerts.
func (s *Sender) mail(companyID, name, lang string, evs []Event, test bool) (subject, body string) {
	var started, ended []string
	for _, e := range evs {
		at := e.Alert.StartedAt // when it started, or ended
		if e.Ended && e.Alert.EndedAt != nil {
			at = *e.Alert.EndedAt
		}
		line := "  " + oneLine(e.Alert.Of()) + " — " + oneLine(s.Text(lang, e.Alert)) + " (" + at.UTC().Format("2006-01-02 15:04 UTC") + ")"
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

// WebhookAlert is the alert of an event, its text in the company's language. One of a network (v1.4) has its network
// and device, its computer's fields empty (so a receiver of before reads it).
type WebhookAlert struct {
	ID        int64           `json:"id"`
	Computer  WebhookComputer `json:"computer"`
	Network   *WebhookNetwork `json:"network,omitempty"`
	Kind      string          `json:"kind"`
	Subject   string          `json:"subject"`
	Detail    string          `json:"detail"`
	Text      string          `json:"text"`
	StartedAt time.Time       `json:"started_at"`
	EndedAt   *time.Time      `json:"ended_at"`
}

// WebhookNetwork is the network of an alert, and its device (by name, "" for the network).
type WebhookNetwork struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Device string `json:"device,omitempty"`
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
		var network *WebhookNetwork
		if slices.Contains(NetworkKinds, a.Kind) {
			network = &WebhookNetwork{ID: a.Network, Name: a.NetworkName, Device: a.DeviceName}
		}
		b.Events = append(b.Events, WebhookEvent{Seq: e.Seq, Event: ev, At: e.At.UTC(), Alert: WebhookAlert{ID: a.ID,
			Computer: WebhookComputer{a.Computer, a.ComputerName}, Network: network, Kind: a.Kind, Subject: a.Subject, Detail: a.Detail,
			Text: s.Text(lang, a), StartedAt: a.StartedAt.UTC(), EndedAt: a.EndedAt}})
	}
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(body))
	if err != nil {
		return safehttp.NoAddress(err)
	}
	ts := time.Now().Unix() // when it is sent, not when the turn began: a receiver refuses an old one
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
		return safehttp.NoAddress(err) // (a webhook's path is its secret: Slack's, Teams')
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return &StatusError{Code: resp.StatusCode}
	}
	return nil
}

// mayTest counts a test of the company's now, and says whether it may go: none went within TestEvery. Kept in this
// server's memory, as the sign-in's limits are.
func (s *Sender) mayTest(companyID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, at := range s.tested {
		if now.Sub(at) >= TestEvery || at.After(now) {
			delete(s.tested, c)
		}
	}
	if _, ok := s.tested[companyID]; ok {
		return false
	}
	if s.tested == nil {
		s.tested = map[string]time.Time{}
	}
	s.tested[companyID] = now
	return true
}

// SendTest sends a test's alert to the company's e-mail addresses (webhook "") or a webhook of it, as one of its
// administrators asks: it doesn't count as an event. One test of a company's goes within TestEvery, whether it went
// through or not: ErrTestTooSoon.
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
	if !s.mayTest(companyID, now) {
		return ErrTestTooSoon
	}
	ev := Event{At: now, Alert: Alert{Computer: strings.Repeat("0", 64), ComputerName: "TEST", Kind: Test, StartedAt: now}}
	return s.deliver(ctx, companyID, name, lang, d, []Event{ev}, now, true)
}
