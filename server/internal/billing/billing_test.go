package billing_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/billing"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// A computer counts in a month at its first contact in it, once, also when removed later; a job's runs count by how
// they ended and the actions that ran by their name; a company's administrators read their own months with the
// computers, the owner of the server every company's counts of a month; counts past the owner's years go.
func TestBilling(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, other, admin, person, owner string
	pc1, pc2 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &acme}, {`INSERT INTO companies (name) VALUES ('Other') RETURNING id`, &other},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &person},
			{`INSERT INTO accounts (email, password_hash, is_owner) VALUES ('owner@example.com', 'x', true) RETURNING id`, &owner}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $3, 'admin'), ($2, $3, 'person')`, admin, person, acme)
	exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $3, '\x00', 'OFFICE-01'), ($2, $3, '\x00', 'OFFICE-02')`, pc1, pc2, acme)

	dec := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		pc string
		at time.Time
	}{{pc1, dec}, {pc1, dec.Add(time.Hour)}, {pc2, dec.Add(2 * time.Hour)}, {pc1, dec.AddDate(0, 1, 0)}} {
		if err := computers.Contact(ctx, s, c.pc, "203.0.113.5", c.at); err != nil {
			t.Fatal(err)
		}
	}
	// A job signed is counted where it is taken (statements.SubmitJob); here its count and its runs' ends
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { return billing.Count(ctx, tx, acme, billing.Jobs, 1, dec) }); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO job_runs (company_id, job, computer_id, expires, script) VALUES ($1, 'j1', $2, $4, $5), ($1, 'j1', $3, $4, $5)`,
		acme, pc1, pc2, dec.Add(time.Hour), make([]byte, 32))
	exec(`INSERT INTO action_runs (company_id, id, computer_id, action, params, requested_at, expires)
	      VALUES ($1, $3, $2, 'restart', '{}', $4, $5), ($1, $6, $2, 'restart', '{}', $4, $5)`,
		acme, pc1, strings.Repeat("1", 32), dec, dec.Add(time.Hour), strings.Repeat("2", 32))
	for _, end := range []error{
		statements.JobRuns.End(ctx, s, acme, pc1, "j1", statements.RunEnd{Status: statements.RunDone}, dec),
		statements.JobRuns.End(ctx, s, acme, pc2, "j1", statements.RunEnd{Status: statements.RunFailed}, dec),
		statements.ActionRuns.End(ctx, s, acme, pc1, strings.Repeat("1", 32), statements.RunEnd{Status: statements.RunDone}, dec),
		statements.ActionRuns.End(ctx, s, acme, pc1, strings.Repeat("2", 32), statements.RunEnd{Status: statements.RunRefused}, dec),
	} {
		if end != nil {
			t.Fatal(end)
		}
	}
	// A run ended twice is counted once (the second end finds no run)
	if err := statements.JobRuns.End(ctx, s, acme, pc1, "j1", statements.RunEnd{Status: statements.RunDone}, dec); !errors.Is(err, statements.ErrNoRun) {
		t.Fatalf("a second end: %v", err)
	}
	exec(`DELETE FROM computers WHERE id = $1`, pc2) // removed later: still counted in December

	lines, pcs, err := billing.Company(ctx, s, admin, acme, dec)
	if err != nil || len(lines) != 2 {
		t.Fatalf("the company's months: %+v %v", lines, err)
	}
	jan, d := lines[0], lines[1]
	if !jan.Month.Equal(billing.Month(dec.AddDate(0, 1, 0))) || jan.Get(billing.Computers) != 1 {
		t.Errorf("January: %+v", jan)
	}
	if d.Get(billing.Computers) != 2 || d.Get(billing.Jobs) != 1 || d.Get(billing.JobRunsOK) != 1 || d.Get(billing.JobRunsFailed) != 1 ||
		d.ActionRuns() != 1 || strings.Join(d.Actions(), ",") != "restart" || d.Company != "Acme" {
		t.Errorf("December: %+v", d)
	}
	if len(pcs) != 2 || pcs[0].Name != "OFFICE-01" || pcs[1].Name != "OFFICE-02" || !pcs[0].First.Equal(dec) {
		t.Errorf("December's computers: %+v", pcs)
	}
	if _, _, err := billing.Company(ctx, s, person, acme, dec); !errors.Is(err, billing.ErrNotAdmin) {
		t.Errorf("a person: %v", err)
	}
	all, err := billing.All(ctx, s, owner, dec)
	if err != nil || len(all) != 1 || all[0].Company != "Acme" || all[0].Get(billing.Computers) != 2 {
		t.Errorf("the owner's December: %+v %v", all, err)
	}
	if _, err := billing.All(ctx, s, admin, dec); !errors.Is(err, billing.ErrNotOwner) {
		t.Errorf("an administrator's all: %v", err)
	}

	// Past the owner's five years (by default), December's are gone, January's a month later (retention.Keeper)
	if err := (&retention.Keeper{Store: s}).Run(ctx, dec.AddDate(5, 1, 0)); err != nil {
		t.Fatal(err)
	}
	if lines, _, _ := billing.Company(ctx, s, admin, acme, dec); len(lines) != 1 || !lines[0].Month.Equal(billing.Month(dec.AddDate(0, 1, 0))) {
		t.Errorf("after five years: %+v", lines)
	}
}

// A first contact in a new month counts however soon after the last one; CountNow counts in the database's month;
// the owner gets every company's computers of a month.
func TestBillingEdges(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, owner string
	pc := strings.Repeat("c", 64)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash, is_owner) VALUES ('owner@example.com', 'x', true) RETURNING id`).Scan(&owner)
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'PC')`, pc, acme)
	nov := time.Date(2026, 11, 30, 23, 59, 30, 0, time.UTC)
	for _, at := range []time.Time{nov, nov.Add(40 * time.Second), nov.Add(55 * time.Second)} {
		if err := computers.Contact(ctx, s, pc, "203.0.113.5", at); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []time.Time{nov, nov.Add(time.Minute)} {
		pcs, err := billing.AllComputers(ctx, s, owner, m)
		if err != nil || len(pcs) != 1 || pcs[0].Company != "Acme" || pcs[0].Name != "PC" {
			t.Errorf("%s: %+v %v", billing.Month(m).Format("2006-01"), pcs, err)
		}
	}
	// CountNow counts in the database's month (statements' stops of runs on the server, and jobs taken)
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return billing.CountNow(ctx, tx, acme, billing.JobRunsStopped, 1)
	}); err != nil {
		t.Fatal(err)
	}
	lines, err := billing.All(ctx, s, owner, time.Now())
	if err != nil || len(lines) != 1 || lines[0].Get(billing.JobRunsStopped) != 1 {
		t.Errorf("stopped: %+v %v", lines, err)
	}
}
