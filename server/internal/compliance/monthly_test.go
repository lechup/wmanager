package compliance_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/compliance"
	"github.com/lechup/wmanager/server/internal/mail"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

type sent struct {
	to      []string
	subject string
	body    string
	files   []string
}

type fakeMail struct {
	sent []sent
	err  error
}

func (f *fakeMail) SendFiles(_ context.Context, to []string, subject, body string, _ time.Time, att ...mail.Attachment) error {
	if f.err != nil {
		return f.err
	}
	s := sent{to: to, subject: subject, body: body}
	for _, a := range att {
		s.files = append(s.files, a.Name+":"+string(a.Data))
	}
	f.sent = append(f.sent, s)
	return nil
}

// The monthly report: made once a month for a company that turned it on, kept, sent to its alert addresses in their
// language with the PDF and CSV; a send that fails said; kept two years; its files for the company's administrators
// only.
func TestMonthly(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	now := time.Date(2026, 12, 1, 0, 30, 0, 0, time.UTC)
	var acme, other, admin, person string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &acme}, {`INSERT INTO companies (name) VALUES ('Other') RETURNING id`, &other},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &person}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $3, 'admin'), ($2, $3, 'person'), ($1, $4, 'admin')`,
			admin, person, acme, other)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	set := compliance.Defaults()
	set.Monthly = true
	if err := compliance.SetSettings(ctx, s, admin, acme, set, now); err != nil {
		t.Fatal(err)
	}
	if err := compliance.SetSettings(ctx, s, admin, other, compliance.Defaults(), now); err != nil { // not monthly
		t.Fatal(err)
	}
	as := alerts.Defaults()
	as.Emails, as.Lang = []string{"it@example.com"}, "pl"
	if err := alerts.SetSettings(ctx, s, admin, acme, as, now); err != nil {
		t.Fatal(err)
	}
	fm := &fakeMail{}
	m := &compliance.Monthly{Store: s, Mail: fm, Log: slog.New(slog.DiscardHandler), PanelURL: "https://wm.example.com",
		Files: func(lang, company string, r compliance.Report) ([]byte, []byte, error) {
			return []byte("pdf " + lang + " " + company), []byte(fmt.Sprintf("csv %d", len(r.Rows))), nil
		},
		Words: func(lang, key string, args ...any) string { return lang + ":" + key + fmt.Sprint(args...) }}
	if err := m.Run(ctx, now); err != nil {
		t.Fatal(err)
	}
	if len(fm.sent) != 1 || fm.sent[0].to[0] != "it@example.com" || !strings.HasPrefix(fm.sent[0].subject, "pl:compliance.mail.subjectAcme2026-12") ||
		strings.Join(fm.sent[0].files, ",") != "compliance-2026-12.pdf:pdf pl Acme,compliance-2026-12.csv:csv 0" ||
		!strings.Contains(fm.sent[0].body, "pl:compliance.mail.panelhttps://wm.example.com/c/"+acme+"/compliance") {
		t.Fatalf("the e-mail: %+v", fm.sent)
	}
	// Again within the month: nothing
	if err := m.Run(ctx, now.Add(10*time.Hour)); err != nil || len(fm.sent) != 1 {
		t.Fatalf("again: %d %v", len(fm.sent), err)
	}
	// The next month, the SMTP server refusing: kept, its key said (not the server's SMTP's own words)
	fm.err = errors.New("530 must authenticate as relay@internal.example")
	if err := m.Run(ctx, now.AddDate(0, 1, 0)); err == nil {
		t.Fatal("no error")
	}
	got, err := compliance.Reports(ctx, s, admin, acme)
	if err != nil || len(got) != 2 || got[0].Month.Format("2006-01") != "2027-01" || got[0].SendError != "alerts.err.mail" ||
		got[0].SentAt != nil || got[1].SentAt == nil || got[0].Lang != "pl" {
		t.Fatalf("the history: %+v %v", got, err)
	}
	// Refused by some addresses only, and no panel's address: sent, the refused named; no link
	fm.err = &mail.RefusedError{Refused: []string{"gone@example.com"}}
	m.PanelURL = ""
	if err := m.Run(ctx, now.AddDate(0, 2, 0)); err != nil {
		t.Fatal(err)
	}
	if got, _ := compliance.Reports(ctx, s, admin, acme); got[0].SentAt == nil || got[0].SendError != "alerts.err.refused:gone@example.com" {
		t.Fatalf("refused by some: %+v", got[0])
	}
	fm.err = nil
	if err := m.Run(ctx, now.AddDate(0, 3, 0)); err != nil || strings.Contains(fm.sent[len(fm.sent)-1].body, "mail.panel") {
		t.Fatalf("without the panel's address: %v %q", err, fm.sent[len(fm.sent)-1].body)
	}
	if b, err := compliance.ReportFile(ctx, s, admin, acme, time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC), "pdf"); err != nil || string(b) != "pdf pl Acme" {
		t.Fatalf("a file: %q %v", b, err)
	}
	if _, err := compliance.ReportFile(ctx, s, admin, acme, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), "csv"); !errors.Is(err, compliance.ErrNoReport) {
		t.Fatalf("a month without one: %v", err)
	}
	if _, err := compliance.Reports(ctx, s, person, acme); !errors.Is(err, compliance.ErrNotAdmin) {
		t.Fatalf("a person's: %v", err)
	}
	if got, _ := compliance.Reports(ctx, s, admin, other); len(got) != 0 {
		t.Fatal("a company without the monthly report has one")
	}
	// Past the company's period (730 days by default): removed at the day's deleting
	if err := m.Run(ctx, now.AddDate(2, 1, 1)); err != nil {
		t.Fatal(err)
	}
	if err := (&retention.Keeper{Store: s}).Run(ctx, now.AddDate(2, 1, 1)); err != nil {
		t.Fatal(err)
	}
	if got, _ := compliance.Reports(ctx, s, admin, acme); len(got) != 3 || got[2].Month.Format("2006-01") != "2027-02" {
		t.Fatalf("after two years: %+v", got)
	}
	// A closed company's month: none (v1.3, requirement 26c); opened again, made
	sent := len(fm.sent)
	exec := func(sql string) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, acme); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE companies SET removal_announced_at = now(), removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1`)
	exec(`UPDATE companies SET closed_at = now() WHERE id = $1`)
	if err := m.Run(ctx, now.AddDate(2, 2, 0)); err != nil || len(fm.sent) != sent {
		t.Fatalf("closed: %d %v", len(fm.sent)-sent, err)
	}
	exec(`UPDATE companies SET closed_at = NULL, removal_announced_at = NULL, removal_close_on = NULL WHERE id = $1`)
	if err := m.Run(ctx, now.AddDate(2, 2, 0)); err != nil || len(fm.sent) != sent+1 {
		t.Fatalf("opened again: %d %v", len(fm.sent)-sent, err)
	}
}
