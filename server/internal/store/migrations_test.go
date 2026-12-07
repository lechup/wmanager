package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// Migrations' steps over rows, run as the tables' owner (no superuser: row-level security forced on it too, so a
// step that doesn't lift it changes no row): 00031's way down removes the log cleared events and counts before its
// check comes back, and up again.
func TestMigrationsOverRows(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	var acme string
	pc := strings.Repeat("a", 64)
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
		                           VALUES ($1, $2, 'PC', 'log_cleared', now(), 'Security', 1102, 1, '{}', now()),
		                                  ($1, $2, 'PC', 'usb', now(), 'Microsoft-Windows-Partition/Diagnostic', 1006, 2, '{}', now())`, acme, pc); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO security_event_drops (company_id, computer_id, hour, kind, count) VALUES ($1, $2, date_trunc('hour', now()), 'log_cleared', 3)`,
			acme, pc)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	count := func(sql string) (n int) {
		t.Helper()
		if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := store.MigrateTo(ctx, d.OwnerURL, 30); err != nil {
		t.Fatalf("down to 30: %v", err)
	}
	if n, m := count(`SELECT count(*) FROM security_events`), count(`SELECT count(*) FROM security_event_drops`); n != 1 || m != 0 {
		t.Fatalf("down to 30: %d events, %d counts", n, m)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
