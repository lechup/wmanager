package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// The tables written by the server's own work only: a member's transaction (an administrator's too) reads them, as
// the panel does, but neither changes nor removes a row (migration 00020).
func TestServerOnlyWrites(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`).Scan(&admin); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin')`, admin, acme); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO member_rights (account_id, company_id, groups, computers, rights) VALUES ($1, $2, '{}', '{}', '{data}')`,
			admin, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO company_loki (company_id, url, login, token, set_at) VALUES ($1, 'https://logs.example.com', '1', 't', $2)`,
			acme, time.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Tx(ctx, store.Who{Account: admin}, func(tx pgx.Tx) error {
		for _, table := range []string{"member_rights", "company_loki"} {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != 1 {
				t.Errorf("%s read: %d %v", table, n, err)
			}
			if tag, err := tx.Exec(ctx, `DELETE FROM `+table); err != nil || tag.RowsAffected() != 0 {
				t.Errorf("%s deleted: %v %v", table, tag, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
