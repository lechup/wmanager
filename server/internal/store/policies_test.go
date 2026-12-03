package store_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// A row of each table written by the server's own work only ($1 the company, $2 a hash).
var inserts = []string{
	`INSERT INTO member_rights (account_id, company_id, groups, computers, rights) SELECT account_id, $1, '{}', '{}', '{data}' FROM memberships WHERE company_id = $1 AND $2::bytea IS NOT NULL`,
	`INSERT INTO company_loki (company_id, url, login, token, set_at) SELECT $1, 'https://logs.example.com', '1', 't', now() WHERE $2::bytea IS NOT NULL`,
	`INSERT INTO computers (id, company_id, public_key, name) VALUES (repeat('a', 64), $1, $2, 'PC')`,
	`INSERT INTO admin_lists (company_id, sequence, list_hash, signed) VALUES ($1, 1, $2, '\x00')`,
	`INSERT INTO statements (company_id, hash, type, job, signed, signed_by) VALUES ($1, $2, 'job', 'j', '\x00', 'k')`,
	`INSERT INTO stored_files (company_id, hash, size) VALUES ($1, $2, 1)`,
	`INSERT INTO enrollment_tokens (company_id, token_hash, uses_left, expires_at) VALUES ($1, $2, 1, now() + interval '1 day')`,
	`INSERT INTO wireguard_keys (computer_id, company_id, tunnel, public_key, signed_at, signature, given_at) VALUES (repeat('a', 64), $1, 'office', 'k', now(), $2, now())`,
}

// The tables written by the server's own work only: a member's transaction (an administrator's too) reads them, as
// the panel does, but neither adds, changes nor removes a row (migrations 00020, 00023).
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
		for _, q := range inserts {
			if _, err := tx.Exec(ctx, q, acme, make([]byte, 32)); err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Tx(ctx, store.Who{Account: admin}, func(tx pgx.Tx) error {
		for _, table := range []string{"member_rights", "company_loki", "computers", "admin_lists", "statements", "stored_files",
			"enrollment_tokens", "wireguard_keys"} {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != 1 {
				t.Errorf("%s read: %d %v", table, n, err)
			}
			// Nothing done: no row the policy shows, refused by its check, or no grant at all (a savepoint around the
			// refusal); a new row as the server's own work adds one (another key)
			var insert string
			for _, q := range inserts {
				if strings.HasPrefix(q, "INSERT INTO "+table+" ") {
					insert = strings.NewReplacer("repeat('a', 64)", "repeat('b', 64)", "($1, 1, $2", "($1, 2, $2").Replace(q)
				}
			}
			for _, sql := range []string{`DELETE FROM ` + table, `UPDATE ` + table + ` SET company_id = company_id`, insert} {
				if _, err := tx.Exec(ctx, `SAVEPOINT try`); err != nil {
					return err
				}
				var args []any
				if strings.HasPrefix(sql, "INSERT") {
					h := make([]byte, 32)
					h[0] = 1
					args = []any{acme, h}
				}
				tag, err := tx.Exec(ctx, sql, args...)
				var pe *pgconn.PgError
				switch {
				case errors.As(err, &pe) && pe.Code == "42501":
					if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT try`); err != nil {
						return err
					}
				case err != nil || tag.RowsAffected() != 0:
					t.Errorf("%s: %v %v", sql, tag, err)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
