package accounts_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// TestCompanyClosed: the owner closes a company announced, from its closing date on (the database's day), its name
// typed; the time of closing is the database's; a closed company changes only when opened again, which ends its
// announcement. Each step is in both chains, an e-mail for the administrators and an event for the receivers. The
// server's role can't delete a company, nor change a column it doesn't change.
func TestCompanyClosed(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	owner, err := accounts.CreateAccount(ctx, s, accounts.SystemActor, "owner@example.com", "Owner", pw, true)
	if err != nil {
		t.Fatal(err)
	}
	by := accounts.Actor{AccountID: owner}
	admin, err := accounts.CreateAccount(ctx, s, by, "admin@example.com", "", pw, false)
	if err != nil {
		t.Fatal(err)
	}
	acme, err := accounts.CreateCompany(ctx, s, by, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := accounts.AddMember(ctx, s, by, acme, admin, accounts.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	// The server's clock far off: the database's day and time count
	now := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	exec := func(sql string, args ...any) error {
		return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, args...)
			return err
		})
	}

	if err := accounts.CloseCompany(ctx, s, by, acme, "Acme", now); !errors.Is(err, accounts.ErrNotAnnounced) {
		t.Fatalf("closed, not announced: %v", err)
	}
	if err := accounts.AnnounceRemoval(ctx, s, by, acme, now.AddDate(0, 0, 7), now); err != nil {
		t.Fatal(err)
	}
	// (the date planned a week after the database's day)
	if err := exec(`UPDATE companies SET removal_close_on = (now() AT TIME ZONE 'UTC')::date + 7 WHERE id = $1`, acme); err != nil {
		t.Fatal(err)
	}
	if err := accounts.CloseCompany(ctx, s, accounts.Actor{AccountID: admin}, acme, "Acme", now); !errors.Is(err, accounts.ErrNotOwner) {
		t.Fatalf("closed by one that isn't the owner: %v", err)
	}
	if err := accounts.CloseCompany(ctx, s, by, "00000000-0000-0000-0000-000000000000", "Acme", now); !errors.Is(err, accounts.ErrNoCompany) {
		t.Fatalf("no such company: %v", err)
	}
	if err := accounts.CloseCompany(ctx, s, by, acme, "acme", now); !errors.Is(err, accounts.ErrCloseName) {
		t.Fatalf("another name typed: %v", err)
	}
	if err := accounts.CloseCompany(ctx, s, by, acme, "Acme", now); !errors.Is(err, accounts.ErrNotYet) {
		t.Fatalf("closed before its date: %v", err)
	}
	// Nor by hand: the database refuses it
	var pg *pgconn.PgError
	if err := exec(`UPDATE companies SET closed_at = now() WHERE id = $1`, acme); !errors.As(err, &pg) || pg.ConstraintName != "companies_close_date" {
		t.Fatalf("closed before its date, by hand: %v", err)
	}

	// Its date come: closed, at the database's time (not the one given), the name typed with spaces around it
	if err := exec(`UPDATE companies SET removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1`, acme); err != nil {
		t.Fatal(err)
	}
	if err := accounts.CloseCompany(ctx, s, by, acme, " Acme ", now); err != nil {
		t.Fatal(err)
	}
	if err := accounts.CloseCompany(ctx, s, by, acme, "Acme", now); err != nil {
		t.Fatalf("closed twice (changes nothing): %v", err)
	}
	// Its event "closed" the last of the closing, after the company chain's entry
	var lastTwo string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT string_agg(type || '.' || kind, ' ' ORDER BY id) FROM (SELECT * FROM company_events
		                         WHERE company_id = $1 ORDER BY id DESC LIMIT 2) e`, acme).Scan(&lastTwo)
	}); err != nil || lastTwo != "audit.company.closed company.closed" {
		t.Fatalf("the closing's events: %q %v", lastTwo, err)
	}
	cs, err := accounts.CompaniesOf(ctx, s, admin)
	if err != nil || len(cs) != 1 || !cs[0].Closed() || time.Since(*cs[0].Removal.ClosedAt).Abs() > time.Minute ||
		!cs[0].Removal.DeleteAt().Equal(cs[0].Removal.ClosedAt.Add(7*24*time.Hour)) {
		t.Fatalf("closed: %+v %v", cs, err)
	}
	closedAt := *cs[0].Removal.ClosedAt
	if all, err := accounts.AllCompanies(ctx, s, by); err != nil || len(all) != 1 || !all[0].Closed() {
		t.Fatalf("the owner's list: %+v %v", all, err)
	}

	// A closed company changes only when opened again: no announcement, no withdrawal, no export; nor by hand
	if err := accounts.AnnounceRemoval(ctx, s, by, acme, now.AddDate(0, 0, 30), now); !errors.Is(err, accounts.ErrClosed) {
		t.Fatalf("announced when closed: %v", err)
	}
	if err := accounts.WithdrawRemoval(ctx, s, by, acme, now); !errors.Is(err, accounts.ErrClosed) {
		t.Fatalf("withdrawn when closed: %v", err)
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { return accounts.Announced(ctx, tx, acme) }); !errors.Is(err, accounts.ErrClosed) {
		t.Fatalf("exported when closed: %v", err)
	}
	for _, sql := range []string{`UPDATE companies SET sso_required = true WHERE id = $1`,
		`UPDATE companies SET closed_at = closed_at - interval '7 days' WHERE id = $1`,
		`UPDATE companies SET removal_close_on = NULL, removal_announced_at = NULL WHERE id = $1`} {
		if err := exec(sql, acme); !errors.As(err, &pg) || pg.ConstraintName != "companies_closed_kept" {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	if err := accounts.AddMember(ctx, s, by, acme, admin, accounts.RolePerson); !errors.Is(err, accounts.ErrClosed) {
		t.Fatalf("a member set when closed: %v", err)
	}
	// The server's role: no DELETE, no UPDATE of the name
	for _, sql := range []string{`DELETE FROM companies WHERE id = $1`, `UPDATE companies SET name = 'Other' WHERE id = $1`} {
		if err := exec(sql, acme); !errors.As(err, &pg) || pg.Code != "42501" {
			t.Fatalf("%s: %v", sql, err)
		}
	}

	// Opened again: as before, its announcement gone; announced again
	if err := accounts.ReopenCompany(ctx, s, accounts.Actor{AccountID: admin}, acme, now); !errors.Is(err, accounts.ErrNotOwner) {
		t.Fatalf("opened again by one that isn't the owner: %v", err)
	}
	if err := accounts.ReopenCompany(ctx, s, by, acme, now); err != nil {
		t.Fatal(err)
	}
	if err := accounts.ReopenCompany(ctx, s, by, acme, now); err != nil {
		t.Fatalf("opened again twice (changes nothing): %v", err)
	}
	if cs, _ := accounts.CompaniesOf(ctx, s, admin); len(cs) != 1 || cs[0].Removal != nil || cs[0].Closed() {
		t.Fatalf("opened again: %+v", cs)
	}
	var reopened time.Time
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT reopened_at FROM companies WHERE id = $1`, acme).Scan(&reopened)
	}); err != nil || time.Since(reopened).Abs() > time.Minute {
		t.Fatalf("the time of opening again (the database's): %v %v", reopened, err)
	}
	if err := accounts.AnnounceRemoval(ctx, s, by, acme, now.AddDate(0, 0, 30), now); err != nil {
		t.Fatalf("announced again: %v", err)
	}

	type step struct{ Kind, Detail string }
	var events, notices []step
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind, concat_ws(' ', data->>'name', (data->>'closed_at')::timestamptz = $2,
		                                                  (data->>'deleted_after')::timestamptz = $2 + interval '7 days')
		                            FROM company_events WHERE company_id = $1 AND type = 'company' ORDER BY id`, acme, closedAt)
		if err != nil {
			return err
		}
		if events, err = pgx.CollectRows(rows, pgx.RowToStructByPos[step]); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT kind, coalesce(detail->>'date', detail->>'deleted_after', '') FROM admin_notices WHERE company_id = $1 AND kind LIKE 'removal.%' ORDER BY id`, acme)
		if err != nil {
			return err
		}
		notices, err = pgx.CollectRows(rows, pgx.RowToStructByPos[step])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// (the date moved by hand twice: an event each; opened again, no "withdrawn")
	want := []step{{"announced", "Acme"}, {"announced", "Acme"}, {"announced", "Acme"}, {"closed", "Acme t t"},
		{"reopened", "Acme"}, {"announced", "Acme"}}
	if !slices.Equal(events, want) {
		t.Fatalf("the company's events: %+v", events)
	}
	deleted := closedAt.Add(7 * 24 * time.Hour).UTC().Format("2006-01-02 15:04 UTC")
	if !slices.Equal(notices, []step{{"removal.announced", "2020-01-08"}, {"removal.closed", deleted}, {"removal.reopened", ""},
		{"removal.announced", "2020-01-31"}}) {
		t.Fatalf("the administrators' e-mails: %+v", notices)
	}
	recs, _, err := audit.Read(ctx, s, store.System, audit.CompanyChain(acme))
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, r := range recs {
		actions = append(actions, r.Entry.Action)
	}
	if !slices.Equal(actions, []string{"company.create", "member.set", "company.removal_announced", "company.closed",
		"company.reopened", "company.removal_announced"}) {
		t.Fatalf("the company's chain: %v", actions)
	}
	if d := recs[3].Entry.Details; d["deleted_after"] != closedAt.Add(7*24*time.Hour).UTC().Format(time.RFC3339) {
		t.Fatalf("closed: %v", d)
	}
	srv, _, err := audit.Read(ctx, s, store.System, audit.ServerChain)
	if err != nil {
		t.Fatal(err)
	}
	var server []string
	for _, r := range srv {
		if d := r.Entry.Details; d["company"] == acme && (r.Entry.Action == "company.closed" || r.Entry.Action == "company.reopened") && d["name"] == "Acme" {
			server = append(server, r.Entry.Action)
		}
	}
	if !slices.Equal(server, []string{"company.closed", "company.reopened"}) {
		t.Fatalf("the server's chain: %q", server)
	}
	// A company with a Loki of its own: its administrators told the server doesn't delete its lines there (26c-4)
	if err := exec(`INSERT INTO company_loki (company_id, url, login, token, set_at) VALUES ($1, 'https://logs.example.com', 'u', 't', now())`, acme); err != nil {
		t.Fatal(err)
	}
	if err := exec(`UPDATE companies SET removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1`, acme); err != nil {
		t.Fatal(err)
	}
	if err := accounts.CloseCompany(ctx, s, by, acme, "Acme", now); err != nil {
		t.Fatal(err)
	}
	var kind string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT kind FROM admin_notices WHERE company_id = $1 ORDER BY id DESC LIMIT 1`, acme).Scan(&kind)
	}); err != nil || kind != "removal.closedloki" {
		t.Fatalf("closed, with a Loki of its own: %q %v", kind, err)
	}
}
