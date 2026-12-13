package notices_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/mail"
	"github.com/lechup/wmanager/server/internal/notices"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

type mailer struct {
	mu   sync.Mutex
	sent []string
	fail error
}

func (m *mailer) Send(_ context.Context, to []string, subject, body string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.sent = append(m.sent, strings.Join(to, ",")+"|"+subject+"|"+body)
	return nil
}

func words(lang, key string, args ...any) string {
	var b strings.Builder
	b.WriteString(lang + ":" + key)
	for _, a := range args {
		b.WriteString(":" + a.(string))
	}
	return b.String()
}

// A notice goes to each administrator (not a person, not a disabled one), in the company's language, its detail's
// values by name; one the SMTP refuses is tried again, a day on given up; without SMTP dropped.
func TestNotices(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme string
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `WITH a AS (INSERT INTO accounts (email, password_hash, disabled) VALUES
		                             ('b@example.com', 'x', false), ('a@example.com', 'x', false), ('p@example.com', 'x', false), ('d@example.com', 'x', true)
		                             RETURNING id, email)
		                        INSERT INTO memberships (account_id, company_id, role)
		                        SELECT id, $1, CASE WHEN email = 'p@example.com' THEN 'person' ELSE 'admin' END FROM a`, acme)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO alert_settings (company_id, lang, kinds, off_days, disk_pct, disk_gb, restart_days, defender_days, set_at)
		                           VALUES ($1, 'pl', '{}', 3, 10, 15, 7, 3, now())`, acme); err != nil {
			return err
		}
		return notices.Add(ctx, tx, acme, "breakglass", map[string]string{"email": "x@example.com", "accounts": "y"}, now)
	}); err != nil {
		t.Fatal(err)
	}
	m := &mailer{fail: errors.New("refused")}
	ns := &notices.Sender{Store: s, Mail: m, Words: words, PanelURL: "https://wm.example.com", Log: slog.New(slog.DiscardHandler)}
	if err := ns.Send(ctx, now); err == nil {
		t.Fatal("a refusal not said")
	}
	// Tried again Retry on, not before (a sender taking it holds it as long)
	m.fail = nil
	if err := ns.Send(ctx, now.Add(time.Minute)); err != nil || len(m.sent) != 0 {
		t.Fatalf("tried again at once: %v %d", err, len(m.sent))
	}
	if err := ns.Send(ctx, now.Add(notices.Retry)); err != nil {
		t.Fatal(err)
	}
	want := "a@example.com,b@example.com|pl:notice.breakglass.subject:Acme:y:x@example.com|pl:notice.breakglass.body:Acme:y:x@example.com\n\n" +
		"pl:notice.footer:Acme:2026-12-13T10:00:00Z:https://wm.example.com"
	if len(m.sent) != 1 || m.sent[0] != want {
		t.Fatalf("sent %q", m.sent)
	}
	if err := ns.Send(ctx, now.Add(2*time.Hour)); err != nil || len(m.sent) != 1 {
		t.Fatalf("sent again: %v %d", err, len(m.sent))
	}
	// Given up a day on; without SMTP dropped
	add := func() {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { return notices.Add(ctx, tx, acme, "x", nil, now) }); err != nil {
			t.Fatal(err)
		}
	}
	add()
	if err := ns.Send(ctx, now.Add(25*time.Hour)); err != nil || len(m.sent) != 1 {
		t.Fatalf("a day on: %v %d", err, len(m.sent))
	}
	// Refused for some addresses: sent to the others, not again
	add()
	m.fail = &mail.RefusedError{Refused: []string{"b@example.com"}}
	if err := ns.Send(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	m.fail = nil
	if err := ns.Send(ctx, now.Add(2*time.Hour)); err != nil || len(m.sent) != 1 {
		t.Fatalf("a partial refusal sent again: %v %d", err, len(m.sent))
	}
	add()
	ns.Mail = nil
	if err := ns.Send(ctx, now); err != nil {
		t.Fatal(err)
	}
	ns.Mail = m
	if err := ns.Send(ctx, now); err != nil || len(m.sent) != 1 {
		t.Fatalf("without SMTP: %v %d", err, len(m.sent))
	}
}
