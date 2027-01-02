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
	`INSERT INTO seal_keys (computer_id, company_id, public_key, signed_at, signature) VALUES (repeat('a', 64), $1, 'k', now(), $2)`,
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
	`INSERT INTO networks (company_id, subnet, gateway_mac, first_seen, last_seen) SELECT $1, ('192.168.' || get_byte($2, 0) || '.0/24')::cidr, '00:16:3e:77:00:01', now(), now()`,
	`INSERT INTO network_computers (network_id, company_id, computer_id, kind, first_seen, last_seen) SELECT (SELECT id FROM networks WHERE company_id = $1 LIMIT 1), $1, repeat('a', 64), 'cable', now(), now() WHERE $2::bytea IS NOT NULL`,
	`INSERT INTO network_devices (network_id, company_id, mac, ipv4, names, ports, first_seen, last_seen) SELECT (SELECT id FROM networks WHERE company_id = $1 LIMIT 1), $1, ('00:80:77:12:34:' || lpad(to_hex(get_byte($2, 0)), 2, '0'))::macaddr, '{}', '[]', '{}', now(), now()`,
	`INSERT INTO network_random (network_id, company_id, day, random) SELECT (SELECT id FROM networks WHERE company_id = $1 LIMIT 1), $1, current_date - get_byte($2, 0), 1`,
	`INSERT INTO computer_macs (computer_id, company_id, mac, last_seen) SELECT repeat('a', 64), $1, ('00:80:77:12:34:' || lpad(to_hex(get_byte($2, 0)), 2, '0'))::macaddr, now()`,
	`INSERT INTO billing_counts (company_id, company_name, month, kind, n) SELECT $1, 'Acme', '2026-12-01', 'action:' || encode($2, 'hex'), 1`,
	`INSERT INTO retention_periods (company_id, kind, days, set_at) SELECT $1, (ARRAY['runs', 'events'])[get_byte($2, 0) + 1], 100, now()`,
	`INSERT INTO retention_runs (company_id, ran_at) SELECT $1, now() WHERE $2::bytea IS NOT NULL`,
	`INSERT INTO company_leavers (company_id, share, set_at) SELECT $1, '\\nas\leavers', now() WHERE $2::bytea IS NOT NULL`,
}

// The tables written by the server's own work only: a member's transaction (an administrator's too) reads them, as
// the panel does, but neither adds, changes nor removes a row (migrations 00020, 00023, 00024, 00026, 00027, 00030,
// 00033, 00034, 00035, 00036, 00037, 00038, 00058, 00086).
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
			"enrollment_tokens", "wireguard_keys", "seal_keys", "bitlocker_keys", "computer_marks", "computer_addresses", "security_events",
			"security_event_drops", "security_event_gaps", "update_waits", "compliance_settings", "compliance_reports",
			"sites", "employees", "records", "record_holders", "billing_computers", "billing_counts", "retention_periods", "retention_runs",
			"company_leavers", "networks", "network_computers", "network_devices", "network_random", "computer_macs"} {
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

// An API token (v1.3, requirement 22) reads its company's rows of the tables its policies name, and nothing else: not
// another company's, not the secrets, keys, statements or settings, nothing once it ended; it writes nothing (the
// server's own work does, after checking its rights); it reads its own row of api_tokens only (migration 00040).
func TestTokenReads(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, other, admin, token, ended, otherToken string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &acme}, {`INSERT INTO companies (name) VALUES ('Other') RETURNING id`, &other},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &admin}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		// A connection of SSO's and its domain (v1.3, 20a), each company's: closed to a token
		for i, c := range []string{acme, other} {
			var conn string
			if err := tx.QueryRow(ctx, `INSERT INTO sso_connections (company_id, name, issuer, client_id, client_secret, groups_claim, set_at)
			                            VALUES ($1, 'IdP', 'https://idp.example.com', 'c', 's', 'groups', now()) RETURNING id`, c).Scan(&conn); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO sso_domains (domain, connection_id, asked_at) VALUES ($1, $2, now())`,
				fmt.Sprintf("c%d.example", i), conn); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO sso_identities (connection_id, issuer, subject, account_id, created_at)
			                           VALUES ($1, 'https://idp.example.com', $2, $3, now())`, conn, fmt.Sprint("s", i), admin); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO sso_flows (state_hash, connection_id, issuer, nonce, verifier, fresh, created_at, expires_at)
			                           VALUES ($1, $2, 'https://idp.example.com', 'n', 'v', false, now(), now() + interval '10 minutes')`,
				[]byte{byte(i)}, conn); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO sso_saml_keys (connection_id, key, cert, made_at) VALUES ($1, '\x01', '\x02', now())`, conn); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO sso_saml_assertions (id_hash, expires_at) VALUES ($1, now() + interval '1 hour')`, []byte{byte(i)}); err != nil {
				return err
			}
		}
		for i, c := range []string{acme, other} {
			if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin')`, admin, c); err != nil {
				return err
			}
			pc := strings.Repeat(string(rune('a'+i)), 64)
			h := make([]byte, 32)
			h[31] = byte(i) // a hash of each company's own
			for _, q := range inserts {
				args := []any{c, h}
				if strings.Contains(q, "repeat('a', 64)") {
					q, args = strings.ReplaceAll(q, "repeat('a', 64)", "$3::text"), append(args, pc)
				}
				if _, err := tx.Exec(ctx, q, args...); err != nil {
					return fmt.Errorf("%s: %w", q, err)
				}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, said_at, inventory, now, errors)
			                           VALUES ($2, $1, now(), now(), now(), '{}', '{}', '{}')`, c, pc); err != nil {
				return err
			}
		}
		// A row of each sign-in table
		for _, q := range []string{
			`INSERT INTO sign_codes (code_hash, account_id, expires_at) VALUES ('\x01', $1, now() + interval '1 hour')`,
			`INSERT INTO sign_tokens (token_hash, account_id, created_at, expires_at) VALUES ('\x01', $1, now(), now() + interval '1 hour')`,
			`INSERT INTO signing_keys (id, account_id, cose) VALUES (repeat('d', 64), $1, '\x00')`,
			`INSERT INTO setup_links (token_hash, account_id, expires_at) VALUES ('\x01', $1, now() + interval '1 hour')`,
			`INSERT INTO passkeys (id, account_id, rp_id, name, credential) VALUES ('\x01', $1, 'wm.example.com', 'key', '{}')`,
			`INSERT INTO sessions (token_hash, account_id, stage, expires_at) VALUES ('\x01', $1, 'full', now() + interval '1 hour')`,
			`INSERT INTO recovery_codes (account_id, code_hash) VALUES ($1, '\x01')`,
		} {
			if _, err := tx.Exec(ctx, q, admin); err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
		}
		for _, q := range []struct {
			company string
			hash    byte
			expires string
			to      *string
		}{{acme, 1, "now() + interval '1 day'", &token}, {acme, 2, "now() - interval '1 second'", &ended}, {other, 3, "now() + interval '1 day'", &otherToken}} {
			h := make([]byte, 32)
			h[0] = q.hash
			if err := tx.QueryRow(ctx, `INSERT INTO api_tokens (company_id, name, hash, rights, all_units, expires, created_at)
			                            VALUES ($1, $3, $2, '{data,records}', true, `+q.expires+`, now() - interval '1 day') RETURNING id`,
				q.company, h, fmt.Sprint("t", q.hash)).Scan(q.to); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// By its rights: a token of records only reads no computer, one of data with some units no billing
	var records, someData string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			hash   byte
			rights string
			all    bool
			to     *string
		}{{4, "{records}", false, &records}, {5, "{data}", false, &someData}} {
			h := make([]byte, 32)
			h[0] = q.hash
			if err := tx.QueryRow(ctx, `INSERT INTO api_tokens (company_id, name, hash, rights, all_units, computers, expires, created_at)
			                            VALUES ($1, $2, $3, $4, $5, '{x}', now() + interval '1 day', now()) RETURNING id`,
				acme, fmt.Sprint("t", q.hash), h, q.rights, q.all).Scan(q.to); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	open := []string{"computers", "inventories", "security_events", "sites", "employees", "records", "billing_computers", "billing_counts"}
	closed := []string{"member_rights", "company_loki", "admin_lists", "statements", "stored_files", "enrollment_tokens",
		"wireguard_keys", "seal_keys", "bitlocker_keys", "computer_marks", "computer_addresses", "security_event_drops", "security_event_gaps",
		"update_waits", "compliance_settings", "compliance_reports", "record_holders", "retention_periods", "retention_runs",
		"memberships", "accounts", "sessions", "recovery_codes", "secrets", "action_files", "alert_settings", "next_states",
		"sign_codes", "sign_tokens", "signing_keys", "setup_links", "passkeys", "company_events", "company_event_heads", "receivers", "sso_connections",
		"sso_domains", "sso_identities", "sso_flows", "sso_saml_keys", "sso_saml_assertions", "company_leavers"}
	count := func(who store.Who, table string) int {
		t.Helper()
		var n int
		if err := s.Tx(ctx, who, func(tx pgx.Tx) error { return tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n) }); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		return n
	}
	for _, table := range open {
		if n := count(store.Who{Token: token}, table); n != 1 {
			t.Errorf("the token reads %d rows of %s, want its company's one", n, table)
		}
		if n := count(store.Who{Token: ended}, table); n != 0 {
			t.Errorf("an ended token reads %d rows of %s", n, table)
		}
	}
	for _, table := range closed {
		if n := count(store.Who{Token: token}, table); n != 0 {
			t.Errorf("the token reads %d rows of %s, closed to it", n, table)
		}
	}
	for who, tables := range map[string]map[string]int{
		records:  {"records": 1, "employees": 0, "sites": 0, "computers": 0, "security_events": 0, "billing_counts": 0},
		someData: {"computers": 1, "security_events": 1, "billing_counts": 0, "billing_computers": 0, "records": 0, "employees": 0},
	} {
		for table, want := range tables {
			if n := count(store.Who{Token: who}, table); n != want {
				t.Errorf("a token of its rights reads %d rows of %s, want %d", n, table, want)
			}
		}
	}
	if n := count(store.Who{Token: token}, "companies"); n != 1 {
		t.Errorf("the token reads %d companies, want its own", n)
	}
	if n := count(store.Who{Token: token}, "api_tokens"); n != 1 {
		t.Errorf("the token reads %d tokens, want its own", n)
	}
	if n := count(store.Who{Account: admin}, "api_tokens"); n != 5 {
		t.Errorf("an administrator reads %d tokens", n)
	}
	// The audit log: its company's chain only
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		a, o, h := "company:"+acme, "company:"+other, make([]byte, 32)
		if _, err := tx.Exec(ctx, `INSERT INTO audit_heads (chain, seq, hash) VALUES ('server', 1, $1), ($2, 1, $1), ($3, 1, $1)`,
			h, a, o); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_log (chain, seq, company_id, entry, hash) VALUES ('server', 1, NULL, '{}', $1),
		                           ($2, 1, $4, '{}', $1), ($3, 1, $5, '{}', $1)`, h, a, o, acme, other); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var chain string
	if err := s.Tx(ctx, store.Who{Token: token}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT string_agg(chain, ',') FROM audit_log`).Scan(&chain)
	}); err != nil || chain != "company:"+acme {
		t.Fatalf("the token's audit log: %q %v", chain, err)
	}
	// It writes nothing
	if err := s.Tx(ctx, store.Who{Token: token}, func(tx pgx.Tx) error {
		for _, sql := range []string{`DELETE FROM computers`, `UPDATE records SET notes = 'x'`, `UPDATE api_tokens SET uses = 9`,
			`DELETE FROM sites`, `UPDATE companies SET sso_required = true`, `DELETE FROM accounts`} { // (no company deleted, nor its name changed, by the server's role at all)
			if tag, err := tx.Exec(ctx, sql); err != nil || tag.RowsAffected() != 0 {
				return fmt.Errorf("%s: %v %v", sql, tag, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	err := s.Tx(ctx, store.Who{Token: token}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO sites (company_id, name) VALUES ($1, 'x')`, acme)
		return err
	})
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "42501" {
		t.Fatalf("an insert: %v", err)
	}
}
