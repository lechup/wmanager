package inventory_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// The rows' policies: a company's members read its computers' inventories, no other account does, and none writes
// them (only the server's own work).
func TestInventoryRows(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, globex, anna, bob string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &acme},
			{`INSERT INTO companies (name) VALUES ('Globex') RETURNING id`, &globex},
			{`INSERT INTO accounts (email, password_hash) VALUES ('anna@example.com', 'x') RETURNING id`, &anna},
			{`INSERT INTO accounts (email, password_hash) VALUES ('bob@example.com', 'x') RETURNING id`, &bob}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'person'), ($3, $4, 'admin')`,
			anna, acme, bob, globex); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-03')`,
			strings.Repeat("a", 64), acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pc := computers.Computer{ID: strings.Repeat("a", 64), Company: acme, Name: "OFFICE-03"}
	g, err := inventory.Parse([]byte(`{"version":1,"inventory":{"last_user":"jan"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if taken, err := inventory.Take(ctx, s, pc, g, time.Now(), time.Nanosecond); err != nil || !taken {
		t.Fatal(taken, err)
	}
	if r, _, _, err := inventory.Of(ctx, s, anna, acme, pc.ID); err != nil || r == nil || r.Inventory["last_user"] != "jan" {
		t.Fatalf("a member reads it: %v %v", r, err)
	}
	if _, _, _, err := inventory.Of(ctx, s, bob, acme, pc.ID); !errors.Is(err, inventory.ErrNotMember) {
		t.Fatalf("another company's administrator: %v", err)
	}
	if r, _, _, err := inventory.Of(ctx, s, bob, globex, pc.ID); err != nil || r != nil {
		t.Fatalf("under his own company: %v %v", r, err)
	}
	// Straight to the tables, as an account: another's rows unseen, none written, none removed
	for who, sql := range map[string]string{
		anna: `INSERT INTO inventory_changes (computer_id, company_id, at, path, kind) VALUES ($1, $2, now(), '{a}', 'added')`,
		bob:  `UPDATE inventories SET errors = '{}' WHERE computer_id = $1 AND company_id = $2`,
	} {
		err := s.Tx(ctx, store.Who{Account: who}, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, sql, pc.ID, acme)
			if err == nil && tag.RowsAffected() == 0 {
				return errors.New("no row")
			}
			return err
		})
		if err == nil {
			t.Errorf("an account wrote: %s", sql)
		}
	}
	for _, who := range []string{anna, bob} {
		var n int
		if err := s.Tx(ctx, store.Who{Account: who}, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM inventories WHERE computer_id = $1`, pc.ID)
			if err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT count(*) FROM inventories`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		if want := map[string]int{anna: 1, bob: 0}[who]; n != want {
			t.Errorf("rows seen (after a DELETE): %d, not %d", n, want)
		}
	}
}
