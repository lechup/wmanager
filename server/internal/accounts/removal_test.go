package accounts_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// TestRemovalAnnounced: the owner announces a company's removal with a closing date 7 to 365 days on, changes the
// date, withdraws it; each step is in both chains, an e-mail for the administrators and an event for the receivers.
func TestRemovalAnnounced(t *testing.T) {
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
	now := time.Date(2026, 12, 16, 23, 30, 0, 0, time.UTC)
	day := func(d int) time.Time { return time.Date(2026, 12, 16+d, 0, 0, 0, 0, time.UTC) }

	if err := accounts.AnnounceRemoval(ctx, s, accounts.Actor{AccountID: admin}, acme, day(30), now); !errors.Is(err, accounts.ErrNotOwner) {
		t.Fatalf("announced by one that isn't the owner: %v", err)
	}
	for _, d := range []int{6, 366, -1} {
		if err := accounts.AnnounceRemoval(ctx, s, by, acme, day(d), now); !errors.Is(err, accounts.ErrCloseDate) {
			t.Fatalf("closing %d days on: %v", d, err)
		}
	}
	if err := accounts.AnnounceRemoval(ctx, s, by, "not-an-id", day(30), now); !errors.Is(err, accounts.ErrNoCompany) {
		t.Fatalf("no such company: %v", err)
	}
	if err := accounts.AnnounceRemoval(ctx, s, by, "00000000-0000-0000-0000-000000000000", day(30), now); !errors.Is(err, accounts.ErrNoCompany) {
		t.Fatalf("no such company: %v", err)
	}
	if err := accounts.WithdrawRemoval(ctx, s, by, acme, now); !errors.Is(err, accounts.ErrNotAnnounced) {
		t.Fatalf("withdrawn when not announced: %v", err)
	}

	// Announced (a time of day in the date is dropped), the same date again changes nothing, another date is
	// told again
	if err := accounts.AnnounceRemoval(ctx, s, by, acme, day(7).Add(15*time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if err := accounts.AnnounceRemoval(ctx, s, by, acme, day(7), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	cs, err := accounts.CompaniesOf(ctx, s, admin)
	if err != nil || len(cs) != 1 || cs[0].Removal == nil || !cs[0].Removal.AnnouncedAt.Equal(now) || cs[0].Removal.CloseDate() != "2026-12-23" {
		t.Fatalf("%+v %v", cs, err)
	}
	if err := accounts.AnnounceRemoval(ctx, s, by, acme, day(365), now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	all, err := accounts.AllCompanies(ctx, s, by)
	if err != nil || len(all) != 1 || all[0].Removal == nil || !all[0].Removal.AnnouncedAt.Equal(now) || all[0].Removal.CloseDate() != "2027-12-16" {
		t.Fatalf("%+v %v", all, err)
	}
	if err := accounts.WithdrawRemoval(ctx, s, accounts.Actor{AccountID: admin}, acme, now); !errors.Is(err, accounts.ErrNotOwner) {
		t.Fatalf("withdrawn by one that isn't the owner: %v", err)
	}
	if err := accounts.WithdrawRemoval(ctx, s, by, acme, now.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if cs, _ := accounts.CompaniesOf(ctx, s, admin); len(cs) != 1 || cs[0].Removal != nil {
		t.Fatalf("withdrawn: %+v", cs)
	}

	type step struct{ Kind, Detail string }
	var events, notices []step
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind, coalesce(data->>'close_on', '') || ' ' || (data->>'name')
		                            FROM company_events WHERE company_id = $1 AND type = 'company' ORDER BY id`, acme)
		if err != nil {
			return err
		}
		if events, err = pgx.CollectRows(rows, pgx.RowToStructByPos[step]); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT kind, coalesce(detail->>'date', '') FROM admin_notices WHERE company_id = $1 AND kind LIKE 'removal.%' ORDER BY id`, acme)
		if err != nil {
			return err
		}
		notices, err = pgx.CollectRows(rows, pgx.RowToStructByPos[step])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	want := []step{{"announced", "2026-12-23 Acme"}, {"announced", "2027-12-16 Acme"}, {"withdrawn", " Acme"}}
	if len(events) != len(want) || events[0] != want[0] || events[1] != want[1] || events[2] != want[2] {
		t.Fatalf("the company's events: %+v", events)
	}
	wantNotices := []step{{"removal.announced", "2026-12-23"}, {"removal.announced", "2027-12-16"}, {"removal.withdrawn", ""}}
	if len(notices) != len(wantNotices) || notices[0] != wantNotices[0] || notices[1] != wantNotices[1] || notices[2] != wantNotices[2] {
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
	if len(actions) != 5 || actions[2] != "company.removal_announced" || actions[3] != "company.removal_announced" ||
		actions[4] != "company.removal_withdrawn" || recs[2].Entry.Details["close_on"] != "2026-12-23" {
		t.Fatalf("the company's chain: %v", actions)
	}
	if _, _, err := audit.Verify(ctx, s, store.System, audit.ServerChain, nil); err != nil {
		t.Fatal(err)
	}
}
