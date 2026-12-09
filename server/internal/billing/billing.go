// Package billing is the reports for billing (v1.3, requirement 36; docs/v1.3.md "36 Reports for billing"): per
// company and month, the computers that reached the server (decided 2026-12-09: at least once in the month, also one
// removed later), the single jobs signed and their runs, the actions approved in advance that ran. Counted as it
// happens (Count), not from the runs, which retention deletes. The company's administrators read their own, with the
// computers' names; the owner of the server reads every company's counts, not their computers.
package billing

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/store"
)

// The kinds counted (an action's is ActionPrefix and its name).
const (
	Computers      = "computers"
	Jobs           = "jobs"
	JobRunsOK      = "job_runs_ok"
	JobRunsFailed  = "job_runs_failed"
	JobRunsStopped = "job_runs_stopped"
	ActionPrefix   = "action:"
)

// Keep is how long the counts are kept: five years, for invoices (docs/v1.3.md; the owner's setting comes with 26).
const Keep = 5 * 366 * 24 * time.Hour

// Errors.
var (
	// ErrNotAdmin is an account that isn't one of the company's administrators.
	ErrNotAdmin = chains.ErrNotAdmin
	// ErrNotOwner is an account that isn't the owner of the server.
	ErrNotOwner = errors.New("billing: only the owner of the server")
)

// Month is the month of a time, as kept: its first day, UTC.
func Month(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// Count adds n to a kind of the company's month, in the transaction of what it counts (the server's own work).
func Count(ctx context.Context, tx pgx.Tx, companyID, kind string, n int, at time.Time) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO billing_counts (company_id, company_name, month, kind, n)
		SELECT id, name, $2, $3, $4 FROM companies WHERE id = $1
		ON CONFLICT (company_id, month, kind) DO UPDATE SET n = billing_counts.n + excluded.n, company_name = excluded.company_name`,
		companyID, Month(at), kind, n)
	return err
}

// CountNow is Count at the database's time (where the caller has no clock of the server's).
func CountNow(ctx context.Context, tx pgx.Tx, companyID, kind string, n int) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO billing_counts (company_id, company_name, month, kind, n)
		SELECT id, name, date_trunc('month', now() AT TIME ZONE 'UTC')::date, $2, $3 FROM companies WHERE id = $1
		ON CONFLICT (company_id, month, kind) DO UPDATE SET n = billing_counts.n + excluded.n, company_name = excluded.company_name`,
		companyID, kind, n)
	return err
}

// Seen counts a computer in the month of its contact, the first time it reaches the server in it: in the
// transaction that writes its contact down.
func Seen(ctx context.Context, tx pgx.Tx, computerID string, at time.Time) error {
	_, err := tx.Exec(ctx, `
		WITH m AS (UPDATE computers SET seen_month = $2 WHERE id = $1 AND seen_month IS DISTINCT FROM $2
		           RETURNING company_id, name),
		     b AS (INSERT INTO billing_computers (company_id, month, computer_id, computer_name, first_at)
		           SELECT company_id, $2, $1, name, $3 FROM m ON CONFLICT DO NOTHING RETURNING company_id)
		INSERT INTO billing_counts (company_id, company_name, month, kind, n)
		SELECT b.company_id, c.name, $2, 'computers', 1 FROM b JOIN companies c ON c.id = b.company_id
		ON CONFLICT (company_id, month, kind) DO UPDATE SET n = billing_counts.n + 1, company_name = excluded.company_name`,
		computerID, Month(at), at)
	return err
}

// Prune removes the counts older than Keep, in the server's own work.
func Prune(ctx context.Context, tx pgx.Tx, now time.Time) error {
	before := Month(now.Add(-Keep))
	if _, err := tx.Exec(ctx, `DELETE FROM billing_counts WHERE month < $1`, before); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM billing_computers WHERE month < $1`, before)
	return err
}

// Line is a company's month: its counts by kind.
type Line struct {
	CompanyID, Company string
	Month              time.Time
	Counts             map[string]int64
}

// Get is a count of the line (0 for none).
func (l Line) Get(kind string) int64 { return l.Counts[kind] }

// Actions are the line's actions, by name, in order.
func (l Line) Actions() []string {
	var out []string
	for k := range l.Counts {
		if name, ok := strings.CutPrefix(k, ActionPrefix); ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// ActionRuns is how many runs of actions approved in advance the line counts.
func (l Line) ActionRuns() int64 {
	var n int64
	for k, v := range l.Counts {
		if strings.HasPrefix(k, ActionPrefix) {
			n += v
		}
	}
	return n
}

// SeenComputer is a computer counted in a month: its name then, and its first contact in it (and its company's, in
// the owner's list).
type SeenComputer struct {
	ID, Name string
	First    time.Time
	Company  string
}

func lines(rows pgx.Rows) ([]Line, error) {
	defer rows.Close()
	var out []Line
	for rows.Next() {
		var id, name, kind string
		var month time.Time
		var n int64
		if err := rows.Scan(&id, &name, &month, &kind, &n); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].CompanyID != id || !out[len(out)-1].Month.Equal(month) {
			out = append(out, Line{CompanyID: id, Company: name, Month: month, Counts: map[string]int64{}})
		}
		out[len(out)-1].Counts[kind] = n
	}
	return out, rows.Err()
}

// Company is the company's months, the newest first, and the computers of one of them (month): its administrators'.
func Company(ctx context.Context, s *store.Store, accountID, companyID string, month time.Time) ([]Line, []SeenComputer, error) {
	var out []Line
	var pcs []SeenComputer
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		r, err := chains.Role(ctx, tx, accountID, companyID)
		if err != nil {
			return err
		}
		if r != "admin" {
			return ErrNotAdmin
		}
		rows, err := tx.Query(ctx, `SELECT company_id::text, company_name, month, kind, n FROM billing_counts
		                            WHERE company_id = $1 ORDER BY month DESC, kind`, companyID)
		if err != nil {
			return err
		}
		if out, err = lines(rows); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT computer_id, computer_name, first_at FROM billing_computers
		                           WHERE company_id = $1 AND month = $2 ORDER BY lower(computer_name), computer_id`, companyID, Month(month))
		if err != nil {
			return err
		}
		pcs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (SeenComputer, error) {
			var c SeenComputer
			return c, r.Scan(&c.ID, &c.Name, &c.First)
		})
		return err
	})
	return out, pcs, err
}

// All is every company's counts of a month, by the company's name: the owner of the server's.
func All(ctx context.Context, s *store.Store, accountID string, month time.Time) ([]Line, error) {
	var out []Line
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := owner(ctx, tx, accountID); err != nil {
			return err
		}
		// One name per company (the newest kind's, should it have been renamed in the month)
		rows, err := tx.Query(ctx, `SELECT company_id::text, max(company_name) OVER (PARTITION BY company_id), month, kind, n
		                            FROM billing_counts WHERE month = $1
		                            ORDER BY lower(max(company_name) OVER (PARTITION BY company_id)), company_id, kind`, Month(month))
		if err != nil {
			return err
		}
		out, err = lines(rows)
		return err
	})
	return out, err
}

// owner checks, in the server's own work, that the account is the owner of the server's.
func owner(ctx context.Context, tx pgx.Tx, accountID string) error {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT is_owner AND NOT disabled FROM accounts WHERE id = $1`, accountID).Scan(&ok); err != nil &&
		!errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !ok {
		return ErrNotOwner
	}
	return nil
}

// AllComputers are every company's computers counted in a month, by company and name: the owner of the server's (the
// design's CSV of a month: a line per company, and the computers of each).
func AllComputers(ctx context.Context, s *store.Store, accountID string, month time.Time) ([]SeenComputer, error) {
	var out []SeenComputer
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := owner(ctx, tx, accountID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT b.computer_id, b.computer_name, b.first_at, c.name FROM billing_computers b
		                            JOIN companies c ON c.id = b.company_id WHERE b.month = $1
		                            ORDER BY lower(c.name), c.id, lower(b.computer_name), b.computer_id`, Month(month))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (SeenComputer, error) {
			var c SeenComputer
			return c, r.Scan(&c.ID, &c.Name, &c.First, &c.Company)
		})
		return err
	})
	return out, err
}
