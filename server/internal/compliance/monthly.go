package compliance

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/mail"
	"github.com/lechup/wmanager/server/internal/store"
)

// The monthly report (v1.2, requirement 14): for each company that turned it on, each month's report made once, in
// its first hours (or when it is turned on), of all its computers; its PDF and CSV kept ReportsKeep as a history for
// audits, and sent by e-mail to the company's alert addresses, in their language.

// ReportsKeep is how long the monthly reports are kept.
const ReportsKeep = 2 * 366 * 24 * time.Hour

// Mailer sends an e-mail with files (mail.Server).
type Mailer interface {
	SendFiles(ctx context.Context, to []string, subject, body string, now time.Time, attachments ...mail.Attachment) error
}

// Monthly makes and sends the monthly reports.
type Monthly struct {
	Store *store.Store
	Mail  Mailer // nil: none sent (the reports still kept)
	// Files is the report as PDF and CSV, in a language, with the company's name
	Files func(lang, company string, r Report) (pdf, csv []byte, err error)
	// Words is a text of the e-mail (compliance.mail.*), in a language
	Words    func(lang, key string, args ...any) string
	PanelURL string
	Log      *slog.Logger
}

// month is the first day of the month of the time, UTC.
func month(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// Run makes the reports of this month not made yet, sends them, and removes those past ReportsKeep.
func (m *Monthly) Run(ctx context.Context, now time.Time) error {
	this := month(now)
	type company struct {
		id, name, lang string
		emails         []string
	}
	var due []company
	err := m.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM compliance_reports WHERE month < $1`, now.Add(-ReportsKeep)); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT c.id, c.name, coalesce(a.lang, 'en'), coalesce(a.emails, '{}')
			FROM compliance_settings cs JOIN companies c ON c.id = cs.company_id
			LEFT JOIN alert_settings a ON a.company_id = cs.company_id
			WHERE cs.monthly AND NOT EXISTS (SELECT 1 FROM compliance_reports r WHERE r.company_id = cs.company_id AND r.month = $1)
			ORDER BY c.id`, this)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c company
			if err := rows.Scan(&c.id, &c.name, &c.lang, &c.emails); err != nil {
				rows.Close()
				return err
			}
			due = append(due, c)
		}
		rows.Close()
		return rows.Err()
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range due {
		if err := m.make(ctx, c.id, c.name, c.lang, c.emails, this, now); err != nil && ctx.Err() == nil {
			errs = append(errs, fmt.Errorf("the monthly compliance report of %s: %w", c.id, err))
		}
	}
	return errors.Join(errs...)
}

// make makes a company's report of the month, keeps it (once: another server's made already is left), and sends it.
func (m *Monthly) make(ctx context.Context, companyID, name, lang string, to []string, this, now time.Time) error {
	var r Report
	if err := m.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		r, err = of(ctx, tx, companyID, nil, now)
		return err
	}); err != nil {
		return err
	}
	pdf, csv, err := m.Files(lang, name, r)
	if err != nil {
		return err
	}
	made := false
	if err := m.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO compliance_reports (company_id, month, made_at, lang, pdf, csv) VALUES ($1, $2, $3, $4, $5, $6)
		                          ON CONFLICT DO NOTHING`, companyID, this, now, lang, pdf, csv)
		made = err == nil && tag.RowsAffected() == 1
		return err
	}); err != nil || !made {
		return err
	}
	if m.Mail == nil || len(to) == 0 {
		return nil
	}
	label := this.Format("2006-01")
	files := "compliance-" + label
	subject := m.Words(lang, "compliance.mail.subject", name, label)
	body := m.Words(lang, "compliance.mail.body", name, label, len(r.Rows))
	if m.PanelURL != "" { // the server's address in the panel's links, when it has one
		body += "\n\n" + m.Words(lang, "compliance.mail.panel", m.PanelURL+"/c/"+companyID+"/compliance")
	}
	sendErr := m.Mail.SendFiles(ctx, to, subject, body, now, mail.Attachment{Name: files + ".pdf", Type: "application/pdf", Data: pdf},
		mail.Attachment{Name: files + ".csv", Type: "text/csv", Data: csv})
	// What the company's administrators see of an error: its key (alerts.ErrorKey), not the server's SMTP's own
	// detail, which goes to the server's log; sent to some, refused by others: sent, the refused named
	var re *mail.RefusedError
	sent, why := sendErr == nil, ""
	if sendErr != nil {
		why, sent = "alerts.err.mail", false // the SMTP server's trouble: said in the server's log
		if errors.As(sendErr, &re) {
			why, sent = alerts.ErrorKey(sendErr), !re.All
		}
		if m.Log != nil {
			m.Log.Warn("the monthly compliance report's e-mail", "company", companyID, "err", sendErr)
		}
	}
	err = m.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE compliance_reports SET sent_at = CASE WHEN $3 THEN $4::timestamptz END, send_error = $5
		                        WHERE company_id = $1 AND month = $2`, companyID, this, sent, now, why)
		return err
	})
	if sent {
		sendErr = nil
	}
	return errors.Join(sendErr, err)
}

// Loop runs the monthly reports every while, until the context ends.
func Loop(ctx context.Context, m *Monthly, every time.Duration, now func() time.Time) {
	for {
		if err := m.Run(ctx, now()); err != nil && ctx.Err() == nil {
			m.Log.Warn("the monthly compliance reports couldn't all be made", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Stored is a monthly report kept: its month, when made, its language, and whether its e-mail went.
type Stored struct {
	Month     time.Time
	MadeAt    time.Time
	Lang      string
	SentAt    *time.Time
	SendError string
}

// Reports are the company's monthly reports kept, the newest first, for one of its administrators.
func Reports(ctx context.Context, s *store.Store, accountID, companyID string) ([]Stored, error) {
	var out []Stored
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT month, made_at, lang, sent_at, send_error FROM compliance_reports WHERE company_id = $1
		                            ORDER BY month DESC`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Stored])
		return err
	})
	return out, err
}

// ErrNoReport is a month without a report kept.
var ErrNoReport = errors.New("compliance: no report of that month")

// ReportFile is a month's report kept, as PDF or CSV ("pdf", "csv"), for one of the company's administrators.
func ReportFile(ctx context.Context, s *store.Store, accountID, companyID string, of time.Time, kind string) ([]byte, error) {
	var out []byte
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		column := "pdf"
		if kind == "csv" {
			column = "csv"
		}
		err := tx.QueryRow(ctx, `SELECT `+column+` FROM compliance_reports WHERE company_id = $1 AND month = $2`, companyID, month(of)).Scan(&out)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoReport
		}
		return err
	})
	return out, err
}
