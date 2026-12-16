// Package notices e-mails a company's administrators what they must know of (v1.3, requirement 20a; docs/v1.3.md
// "20 SSO for the panel"): an account for a provider that is down signed in, SSO required set or lifted... Each is
// written with the change itself (Add, in its transaction), and sent after to the e-mail of each administrator of the
// company; one the server's SMTP refuses is tried again at the next turn, and given up GiveUp on. The same change is
// in the company's audit log, which its receivers get: against a provider that also holds the company's mail, the
// e-mails can be deleted before they are read, and only a receiver off that provider is sure to see them.
package notices

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/mail"
	"github.com/lechup/wmanager/server/internal/store"
)

// GiveUp is how long a notice is tried; Retry how long a sender holds the notices it took (two servers side by side
// send each once), and when one the SMTP refused is tried again.
const (
	GiveUp = 24 * time.Hour
	Retry  = 5 * time.Minute
)

// Add writes a notice for a company's administrators, in the transaction of its change: its kind (the e-mail's
// words, notice.<kind>.subject and .body) and its detail (the words' arguments, by name).
func Add(ctx context.Context, tx pgx.Tx, companyID, kind string, detail map[string]string, at time.Time) error {
	if detail == nil {
		detail = map[string]string{}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO admin_notices (company_id, kind, detail, at, next_try) VALUES ($1, $2, $3, $4, $4)`, companyID, kind, raw, at)
	return err
}

// AddGone writes the notice of a company deleted (v1.3, requirement 26c), in the transaction of its deleting: no
// company to read the name, the addresses and the language from after, so they are kept in it.
func AddGone(ctx context.Context, tx pgx.Tx, name string, emails []string, lang, kind string, detail map[string]string, at time.Time) error {
	if emails == nil {
		emails = []string{}
	}
	if detail == nil {
		detail = map[string]string{}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO admin_notices (company_name, emails, lang, kind, detail, at, next_try) VALUES ($1, $2, $3, $4, $5, $6, $6)`,
		name, emails, lang, kind, raw, at)
	return err
}

// Mailer sends an e-mail (mail.Server's Send).
type Mailer interface {
	Send(ctx context.Context, to []string, subject, body string, now time.Time) error
}

// Sender sends the notices.
type Sender struct {
	Store *store.Store
	Mail  Mailer // nil: the server sends no e-mail (the notices are dropped: the audit log has them)
	// Words is a message in a language (notice.<kind>.subject, notice.<kind>.body with the detail's values by
	// name, notice.footer with the company's name and the panel's address)
	Words    func(lang, key string, args ...any) string
	PanelURL string
	Log      *slog.Logger
}

type notice struct {
	id                  int64
	company, name, kind string
	lang                string
	detail              map[string]string
	at                  time.Time
	to                  []string
}

// Send sends the notices due, oldest first, each taken for Retry (another sender leaves it); those of a day ago
// given up.
func (s *Sender) Send(ctx context.Context, now time.Time) error {
	var ns []notice
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM admin_notices WHERE at < $1 OR $2`, now.Add(-GiveUp), s.Mail == nil); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `UPDATE admin_notices SET next_try = $2
		                            WHERE id IN (SELECT id FROM admin_notices WHERE next_try <= $1 OR next_try = at -- one not taken yet: at once
		                                         ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED)
		                            RETURNING id`, now, now.Add(Retry))
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return err
		}
		// (a company's deleted: no company, its name, addresses and language kept in the notice)
		rows, err = tx.Query(ctx, `SELECT n.id, coalesce(n.company_id::text, ''), coalesce(c.name, n.company_name), n.kind, n.detail, n.at,
		                                   coalesce(n.lang, l.lang, 'en'),
		                                   CASE WHEN n.company_id IS NULL THEN n.emails
		                                   ELSE coalesce((SELECT array_agg(a.email ORDER BY a.email) FROM memberships m JOIN accounts a ON a.id = m.account_id
		                                                  WHERE m.company_id = n.company_id AND m.role = 'admin' AND NOT a.disabled), '{}') END
		                            FROM admin_notices n LEFT JOIN companies c ON c.id = n.company_id
		                            LEFT JOIN alert_settings l ON l.company_id = n.company_id
		                            WHERE n.id = ANY($1) ORDER BY n.id`, ids)
		if err != nil {
			return err
		}
		ns, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (notice, error) {
			var n notice
			var raw []byte
			if err := r.Scan(&n.id, &n.company, &n.name, &n.kind, &raw, &n.at, &n.lang, &n.to); err != nil {
				return n, err
			}
			return n, json.Unmarshal(raw, &n.detail)
		})
		return err
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, n := range ns {
		err := s.send(ctx, n, now)
		var re *mail.RefusedError
		if errors.As(err, &re) && !re.All { // sent to the others: a mailbox gone isn't sent to again
			s.Log.Warn("a notice to the administrators refused for some", "company", n.company, "kind", n.kind, "err", err)
			err = nil
		}
		if err != nil {
			s.Log.Warn("a notice to the administrators not sent", "company", n.company, "kind", n.kind, "err", err)
			errs = append(errs, err)
		}
		if err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			if err == nil {
				_, err := tx.Exec(ctx, `DELETE FROM admin_notices WHERE id = $1`, n.id)
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE admin_notices SET error = $2 WHERE id = $1`, n.id, truncate(err.Error(), 500))
			return err
		}); err != nil {
			return err
		}
	}
	return errors.Join(errs...)
}

func (s *Sender) send(ctx context.Context, n notice, now time.Time) error {
	if len(n.to) == 0 {
		return nil // no administrator (the owner sets one): the audit log has it
	}
	keys := make([]string, 0, len(n.detail))
	for k := range n.detail {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	args := []any{n.name}
	for _, k := range keys {
		args = append(args, n.detail[k])
	}
	subject := s.Words(n.lang, "notice."+n.kind+".subject", args...)
	body := s.Words(n.lang, "notice."+n.kind+".body", args...) + "\n\n" +
		s.Words(n.lang, "notice.footer", n.name, n.at.UTC().Format(time.RFC3339), s.PanelURL)
	if err := s.Mail.Send(ctx, n.to, subject, body, now); err != nil {
		return fmt.Errorf("the e-mail: %w", err)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// Loop sends the notices every period until the context ends.
func (s *Sender) Loop(ctx context.Context, every time.Duration, now func() time.Time) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Send(ctx, now()); err != nil && ctx.Err() == nil {
			s.Log.Warn("the notices to the administrators", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
