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
	`INSERT INTO bitlocker_keys (computer_id, company_id, protector, drive, given_at) SELECT repeat('a', 64), $1, encode($2, 'hex'), 'C:', now()`,
	`INSERT INTO computer_marks (company_id, computer_id, hash, type, signed, signed_at, signed_by, received_at) VALUES ($1, repeat('a', 64), $2, 'found', '\x00', now(), 'k', now())`,
	`INSERT INTO computer_addresses (company_id, computer_id, computer_name, address, first_seen, last_seen) SELECT $1, encode($2, 'hex'), 'PC', '203.0.113.5', now(), now()`,
	`INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at) SELECT $1, repeat('a', 64), 'PC', 'usb', now(), 'System', 1006, get_byte($2, 0) + 1, '{}', now()`,
	`INSERT INTO security_event_drops (company_id, computer_id, hour, kind, count) SELECT $1, repeat('a', 64), now(), 'usb', get_byte($2, 0) + 1`,
	`INSERT INTO security_event_gaps (company_id, computer_id, log, first, last, received_at) SELECT $1, repeat('a', 64), 'Security', 1, get_byte($2, 0) + 1, now()`,
	`INSERT INTO update_waits (computer_id, company_id, update_id, kind, first_seen) SELECT repeat('a', 64), $1, encode($2, 'hex'), 'security', now()`,
	`INSERT INTO compliance_settings (company_id, checks, signature_days, update_days, contact_days, admins, win10_esu, set_at) SELECT $1, '{}', 3, 14, 7, ARRAY[encode($2, 'hex')], false, now()`,
	`INSERT INTO compliance_reports (company_id, month, made_at, lang, pdf, csv) SELECT $1, '2026-12-01', now(), 'en', $2, $2`,
	`INSERT INTO sites (company_id, name) SELECT $1, encode($2, 'hex')`,
	`INSERT INTO employees (company_id, name, created_at) SELECT $1, encode($2, 'hex'), now()`,
	`INSERT INTO records (company_id, serial, set_at) SELECT $1, encode($2, 'hex'), now()`,
	`INSERT INTO record_holders (record_id, company_id, employee_id, since) SELECT (SELECT id FROM records WHERE company_id = $1 LIMIT 1), $1, (SELECT id FROM employees WHERE company_id = $1 LIMIT 1), now() WHERE $2::bytea IS NOT NULL`,
	`INSERT INTO billing_computers (company_id, month, computer_id, computer_name, first_at) SELECT $1, '2026-12-01', encode($2, 'hex'), 'PC', now()`,
	`INSERT INTO billing_counts (company_id, company_name, month, kind, n) SELECT $1, 'Acme', '2026-12-01', 'action:' || encode($2, 'hex'), 1`,
	`INSERT INTO retention_periods (company_id, kind, days, set_at) SELECT $1, (ARRAY['runs', 'events'])[get_byte($2, 0) + 1], 100, now()`,
	`INSERT INTO retention_runs (company_id, ran_at) SELECT $1, now() WHERE $2::bytea IS NOT NULL`,
}

// The tables written by the server's own work only: a member's transaction (an administrator's too) reads them, as
// the panel does, but neither adds, changes nor removes a row (migrations 00020, 00023, 00024, 00026, 00027, 00030,
// 00033, 00034, 00035, 00036, 00037, 00038).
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
			"enrollment_tokens", "wireguard_keys", "bitlocker_keys", "computer_marks", "computer_addresses", "security_events",
			"security_event_drops", "security_event_gaps", "update_waits", "compliance_settings", "compliance_reports",
			"sites", "employees", "records", "record_holders", "billing_computers", "billing_counts", "retention_periods", "retention_runs"} {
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

// The owner's limits of retention are read by every transaction (the companies' pages show them) and written by the
// server's own work only (migration 00038).
func TestRetentionLimitsServerOnly(t *testing.T) {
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
		if _, err := tx.Exec(ctx, `INSERT INTO retention_limits (kind, least_days, most_days, set_at) VALUES ('runs', 30, 100, now())`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO retention_owner (billing_years, set_at) VALUES (7, now())`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Tx(ctx, store.Who{Account: admin}, func(tx pgx.Tx) error {
		for _, c := range []struct{ table, set, insert string }{
			{"retention_limits", "least_days = 1", `INSERT INTO retention_limits (kind, least_days, most_days, set_at) VALUES ('events', 1, 2, now())`},
			{"retention_owner", "billing_years = 1", `INSERT INTO retention_owner (billing_years, set_at) VALUES (1, now()) ON CONFLICT DO NOTHING`},
		} {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+c.table).Scan(&n); err != nil || n != 1 {
				t.Errorf("%s read: %d %v", c.table, n, err)
			}
			for _, sql := range []string{`DELETE FROM ` + c.table, `UPDATE ` + c.table + ` SET ` + c.set, c.insert} {
				if _, err := tx.Exec(ctx, `SAVEPOINT try`); err != nil {
					return err
				}
				tag, err := tx.Exec(ctx, sql)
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

// The sends of security events taken (their ids) are the server's own work's only: a member's transaction neither
// reads nor writes one (migration 00030).
func TestEventSendsServerOnly(t *testing.T) {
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
		_, err := tx.Exec(ctx, `INSERT INTO security_event_sends (computer_id, send, received_at) VALUES (repeat('a', 64), repeat('0', 32), now())`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Tx(ctx, store.Who{Account: admin}, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM security_event_sends`).Scan(&n); err != nil || n != 0 {
			t.Errorf("a member reads %d sends: %v", n, err)
		}
		tag, err := tx.Exec(ctx, `DELETE FROM security_event_sends`)
		if err == nil && tag.RowsAffected() != 0 {
			t.Errorf("a member removed a send")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// BitLocker's recovery passwords are the server's own work's only, as the secrets' values: a member's transaction (an
// administrator's too) neither reads nor writes one; the panel shows one through ShowBitLockerKey (migration 00024).
func TestRecoveryPasswordsServerOnly(t *testing.T) {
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
		for _, q := range []string{
			`INSERT INTO memberships (account_id, company_id, role) VALUES ($2, $1, 'admin')`,
			`INSERT INTO computers (id, company_id, public_key, name) SELECT repeat('a', 64), $1, '\x00', 'PC' WHERE $2::text IS NOT NULL`,
			`INSERT INTO bitlocker_keys (computer_id, company_id, protector, drive, given_at) SELECT repeat('a', 64), $1, '{A}', 'C:', now() WHERE $2::text IS NOT NULL`,
			`INSERT INTO bitlocker_passwords (computer_id, protector, password) SELECT repeat('a', 64), '{A}', '000000-111111-222222-333333-444444-555555-666666-000011' WHERE $1::uuid IS NOT NULL AND $2::text IS NOT NULL`,
		} {
			if _, err := tx.Exec(ctx, q, acme, admin); err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Tx(ctx, store.Who{Account: admin}, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM bitlocker_passwords`).Scan(&n); err != nil || n != 0 {
			t.Errorf("a member reads %d recovery passwords: %v", n, err)
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM bitlocker_keys`).Scan(&n); err != nil || n != 1 {
			t.Errorf("a member reads %d keys' ids: %v", n, err)
		}
		if _, err := tx.Exec(ctx, `SAVEPOINT try`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO bitlocker_passwords (computer_id, protector, password) VALUES (repeat('a', 64), '{A}', 'x')`)
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "42501" {
			t.Errorf("a member wrote a recovery password: %v", err)
		}
		_, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT try`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
