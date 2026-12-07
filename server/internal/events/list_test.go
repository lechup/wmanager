package events_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/events"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// The panel's lists: a company's events, the newest first by Windows' time, of the computers given (none: none;
// nil: all), of one computer or kind, page by page before a place; a member of another company sees none; the events
// not kept and the stretches lost since a time.
func TestListAndLosses(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	var acme, other, admin, stranger string
	pcA, pcB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &acme}, {`INSERT INTO companies (name) VALUES ('Other') RETURNING id`, &other},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('s@example.com', 'x') RETURNING id`, &stranger}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin'), ($3, $4, 'admin')`,
			admin, acme, stranger, other); err != nil {
			return err
		}
		for i := range 5 { // A: signins at 11:00, 11:01, ... B: one USB drive at 11:02
			if _, err := tx.Exec(ctx, `INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
			                           VALUES ($1, $2, 'OFFICE-01', 'signin_failed', $3, 'Security', 4625, $4, '{"account":"anna"}', $5)`,
				acme, pcA, now.Add(-time.Hour+time.Duration(i)*time.Minute), i+1, now); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
		                           VALUES ($1, $2, 'OFFICE-02', 'usb', $3, 'Microsoft-Windows-Partition/Diagnostic', 1006, 1, '{"model":"DT"}', $4)`,
			acme, pcB, now.Add(-58*time.Minute), now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO security_event_drops (company_id, computer_id, hour, kind, count) VALUES ($1, $2, $3, 'signin_failed', 40),
		                           ($1, $2, $4, 'admins', 1)`, acme, pcA, now.Truncate(time.Hour), now.Add(-48*time.Hour).Truncate(time.Hour)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO security_event_gaps (company_id, computer_id, log, first, last, received_at) VALUES ($1, $2, 'Security', 100, 900, $3)`,
			acme, pcB, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	list := func(f events.Filter) (out []string) {
		t.Helper()
		evs, err := events.List(ctx, s, admin, acme, f)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			out = append(out, e.ComputerName+" "+e.Kind+" "+e.At.UTC().Format("15:04")+" "+e.Fields["account"]+e.Fields["model"])
		}
		return out
	}
	if got := strings.Join(list(events.Filter{}), ","); got != "OFFICE-01 signin_failed 11:04 anna,OFFICE-01 signin_failed 11:03 anna,"+
		"OFFICE-02 usb 11:02 DT,OFFICE-01 signin_failed 11:02 anna,OFFICE-01 signin_failed 11:01 anna,OFFICE-01 signin_failed 11:00 anna" {
		t.Fatalf("all: %s", got)
	}
	if got := list(events.Filter{Computers: []string{pcB}}); len(got) != 1 || list(events.Filter{Computers: []string{}}) != nil {
		t.Fatalf("of the computers given: %q", got)
	}
	if got := list(events.Filter{Computer: pcA, Kind: "signin_failed", Limit: 2}); len(got) != 2 || got[1] != "OFFICE-01 signin_failed 11:03 anna" {
		t.Fatalf("a page: %q", got)
	}
	// The next page, before the second's place
	page, _ := events.List(ctx, s, admin, acme, events.Filter{Computer: pcA, Limit: 2})
	if got := list(events.Filter{Computer: pcA, Limit: 2, BeforeAt: page[1].At, BeforeSeq: page[1].Seq}); strings.Join(got, ",") !=
		"OFFICE-01 signin_failed 11:02 anna,OFFICE-01 signin_failed 11:01 anna" {
		t.Fatalf("the next page: %q", got)
	}
	if evs, err := events.List(ctx, s, stranger, acme, events.Filter{}); err != nil || len(evs) != 0 {
		t.Fatalf("another company's member: %d %v", len(evs), err)
	}
	drops, gaps, err := events.Losses(ctx, s, admin, acme, nil, "", now.Add(-24*time.Hour))
	if err != nil || len(drops) != 1 || drops[0].Count != 40 || len(gaps) != 1 || gaps[0].Last != 900 {
		t.Fatalf("the losses: %+v %+v %v", drops, gaps, err)
	}
	if drops, gaps, err := events.Losses(ctx, s, admin, acme, []string{pcA}, "", now.Add(-72*time.Hour)); err != nil || len(drops) != 2 || len(gaps) != 0 {
		t.Fatalf("of A: %+v %+v %v", drops, gaps, err)
	}
}
