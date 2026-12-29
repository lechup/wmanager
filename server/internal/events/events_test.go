package events_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/events"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// A computer over the hour's limit: the events new to the server dropped and counted once; the same send given again
// (its answer lost) counts them no second time.
func TestTakeOverLimitAgain(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	now := time.Date(2026, 12, 7, 12, 30, 0, 0, time.UTC)
	pc := computers.Computer{ID: strings.Repeat("a", 64), Name: "OFFICE-01"}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&pc.Company); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-01')`,
			pc.ID, pc.Company); err != nil {
			return err
		}
		// The last hour full: records 1..MaxEventsHour
		_, err := tx.Exec(ctx, `INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
		                        SELECT $1, $2, 'OFFICE-01', 'signin_failed', $3, 'Security', 4625, n, '{}', $3
		                        FROM generate_series(1, $4::int) n`, pc.Company, pc.ID, now.Add(-time.Minute), agentproto.MaxEventsHour)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var evs []agentproto.SecurityEvent
	for i := range 5 {
		evs = append(evs, agentproto.SecurityEvent{Kind: agentproto.EventSignInFailed, At: now.Add(-time.Second), Log: "Security", ID: 4625,
			Record: int64(agentproto.MaxEventsHour + 1 + i), Fields: map[string]string{}})
	}
	send := strings.Repeat("1", 32)
	count := func() (n int) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT coalesce(sum(count), 0)::int FROM security_event_drops WHERE computer_id = $1`, pc.ID).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	got, err := events.Take(ctx, s, pc, send, evs, nil, nil, now)
	if err != nil || len(got.Kept) != 0 || got.Dropped[agentproto.EventSignInFailed] != 5 || count() != 5 {
		t.Fatalf("the first giving: %+v %v, %d counted", got, err, count())
	}
	for range 2 {
		got, err = events.Take(ctx, s, pc, send, evs, nil, nil, now.Add(time.Minute))
		if err != nil || len(got.Kept) != 0 || len(got.Dropped) != 0 {
			t.Fatalf("given again: %+v %v", got, err)
		}
	}
	if n := count(); n != 5 {
		t.Fatalf("%d dropped counted, want 5: a send given again counted its drops again", n)
	}
	// Another send of the same over-limit events: the server has none of them, so they count (the agent's own
	// resends carry the same send id)
	if got, err := events.Take(ctx, s, pc, strings.Repeat("2", 32), evs[:1], nil, nil, now.Add(2*time.Minute)); err != nil ||
		got.Dropped[agentproto.EventSignInFailed] != 1 {
		t.Fatalf("another send: %+v %v", got, err)
	}
}
