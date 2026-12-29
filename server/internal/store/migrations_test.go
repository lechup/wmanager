package store_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// Migrations' steps over rows, run as the tables' owner (no superuser: row-level security forced on it too, so a
// step that doesn't lift it changes no row): 00031's way down removes the log cleared events and counts before its
// check comes back; 00032 turns the security events' default alerts on in the settings a company saved, and off
// again on its way down; and up again.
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
	kinds := func() (k []string) {
		t.Helper()
		if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT kinds FROM alert_settings WHERE company_id = $1`, acme).Scan(&k)
		}); err != nil {
			t.Fatal(err)
		}
		return k
	}
	if err := store.MigrateTo(ctx, d.OwnerURL, 31); err != nil {
		t.Fatalf("down to 31: %v", err)
	}
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO alert_settings (company_id, kinds, off_days, disk_pct, disk_gb, restart_days, defender_days, set_at)
		                        VALUES ($1, '{disk,admins}', 3, 10, 15, 7, 3, now())`, acme)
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
	if err := store.MigrateTo(ctx, d.OwnerURL, 32); err != nil {
		t.Fatalf("up to 32: %v", err)
	}
	if k := kinds(); strings.Join(k, ",") != "disk,admins,signins,log_cleared" {
		t.Fatalf("the settings after 32: %v", k)
	}
	if err := store.MigrateTo(ctx, d.OwnerURL, 30); err != nil {
		t.Fatalf("down to 30: %v", err)
	}
	if n, m := count(`SELECT count(*) FROM security_events`), count(`SELECT count(*) FROM security_event_drops`); n != 1 || m != 0 {
		t.Fatalf("down to 30: %d events, %d counts", n, m)
	}
	if k := kinds(); strings.Join(k, ",") != "disk" {
		t.Fatalf("the settings after 31's way down: %v", k)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatalf("up again: %v", err)
	}
}

// 44's way down takes the syslog receivers away, the webhooks kept, through the forced row security that holds the
// owner too; and a syslog receiver's address, host:port, may be shorter than an https:// one.
func TestSyslogReceiversDown(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	count := func() (webhooks, syslog int) {
		t.Helper()
		if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE kind = 'webhook'), count(*) FILTER (WHERE kind <> 'webhook') FROM receivers`).
				Scan(&webhooks, &syslog)
		}); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var acme string
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO receivers (company_id, kind, name, url, secret, types, seq, added_at)
		                        VALUES ($1, 'webhook', 'Hook', 'https://hook.example.com', 's', '{alert}', 0, now()),
		                               ($1, 'syslog', 'SIEM', 'elk:6514', '', '{alert}', 0, now())`, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(ctx, d.OwnerURL, 43); err != nil {
		t.Fatalf("down to 43: %v", err)
	}
	if w, s := count(); w != 1 || s != 0 {
		t.Fatalf("down to 43: %d webhooks, %d syslog receivers", w, s)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatalf("up again: %v", err)
	}
}

// 46's and 47's ways down take Defender's detections, the agent's refusals and their alerts' kinds away, through the
// forced row security; their ways up turn the alerts on for a company that saved its settings.
func TestThreatEventsDown(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	var acme string
	pc := strings.Repeat("a", 64)
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
		                        VALUES ($1, $2, 'PC', 'threat', now(), 'Microsoft-Windows-Windows Defender/Operational', 1116, 1, '{}', now()),
		                               ($1, $2, 'PC', 'refused', now(), 'wmanager', 1, 3, '{}', now()),
		                               ($1, $2, 'PC', 'usb', now(), 'Microsoft-Windows-Partition/Diagnostic', 1006, 2, '{}', now())`, acme, pc)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(ctx, d.OwnerURL, 45); err != nil {
		t.Fatalf("down to 45: %v", err)
	}
	var n int
	var kinds []string
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM security_events`).Scan(&n); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO alert_settings (company_id, kinds, off_days, disk_pct, disk_gb, restart_days, defender_days, set_at)
		                        VALUES ($1, '{disk,log_cleared}', 3, 10, 15, 7, 3, now())`, acme)
		return err
	}); err != nil || n != 1 {
		t.Fatalf("down to 45: %d events, %v", n, err)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT kinds FROM alert_settings WHERE company_id = $1`, acme).Scan(&kinds)
	}); err != nil || strings.Join(kinds, ",") != "disk,log_cleared,threat,refused,password" {
		t.Fatalf("the settings after 46: %v %v", kinds, err)
	}
	// The alert of an employee's account without a password of their own (55, v1.3 requirement 31): on for the
	// companies that saved their settings, off again below it
	if err := store.MigrateTo(ctx, d.OwnerURL, 54); err != nil {
		t.Fatalf("down to 54: %v", err)
	}
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT kinds FROM alert_settings WHERE company_id = $1`, acme).Scan(&kinds)
	}); err != nil || strings.Join(kinds, ",") != "disk,log_cleared,threat,refused" {
		t.Fatalf("the settings at 54: %v %v", kinds, err)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatalf("up again: %v", err)
	}
}

// 65's way down takes the devices' retention period and limits away, through the forced row security, before the
// kinds' checks come back without them.
func TestDevicesDown(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	count := func() (n int) {
		t.Helper()
		if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM retention_periods WHERE kind = 'devices') +
			                                (SELECT count(*) FROM retention_limits WHERE kind = 'devices')`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var acme string
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO retention_periods (company_id, kind, days, set_at) VALUES ($1, 'devices', 30, now()),
		                           ($1, 'runs', 30, now())`, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO retention_limits (kind, least_days, most_days, set_at) VALUES ('devices', 7, 365, now())`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("made %d", n)
	}
	if err := store.MigrateTo(ctx, d.OwnerURL, 64); err != nil {
		t.Fatalf("down to 64: %v", err)
	}
	var runs int
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM retention_periods WHERE kind = 'runs'`).Scan(&runs)
	}); err != nil || runs != 1 {
		t.Fatalf("the other kinds: %d %v", runs, err)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if n := count(); n != 0 {
		t.Fatalf("kept %d", n)
	}
}

// The networks' alerts (70, v1.4 part 38d) down: theirs deleted (the computers' kept), their kinds out of the
// settings; up again, the settings without them (off until turned on).
func TestNetworkAlertsDown(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	var acme string
	pc := strings.Repeat("a", 64)
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'PC', now())`,
			pc, acme); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `WITH n AS (INSERT INTO networks (company_id, subnet, gateway_mac, first_seen, last_seen)
		                                      VALUES ($1, '192.168.10.0/24', '00:16:3e:77:00:01', now(), now()) RETURNING id)
		                           INSERT INTO alerts (company_id, computer_name, network_id, network_name, device_name, kind, subject, started_at)
		                           SELECT $1, '', id, 'Office', 'Printer', 'device', 'x', now() FROM n`, acme); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO alerts (company_id, computer_id, computer_name, kind, started_at) VALUES ($1, $2, 'PC', 'off', now()),
		                           ($1, NULL, '', 'supply', now()), ($1, NULL, '', 'new_device', now())`, acme, pc); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO alert_settings (company_id, kinds, off_days, disk_pct, disk_gb, restart_days, defender_days, set_at)
		                        VALUES ($1, '{disk,device,supply,link,new_device}', 3, 10, 15, 7, 3, now())`, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(ctx, d.OwnerURL, 69); err != nil {
		t.Fatalf("down to 69: %v", err)
	}
	var kinds []string
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT array_agg(kind ORDER BY kind) FROM alerts`).Scan(&kinds); err != nil {
			return err
		}
		if strings.Join(kinds, ",") != "off" {
			return fmt.Errorf("the alerts kept: %v", kinds)
		}
		return tx.QueryRow(ctx, `SELECT kinds FROM alert_settings`).Scan(&kinds)
	}); err != nil || strings.Join(kinds, ",") != "disk" {
		t.Fatalf("down to 69: %v %v", kinds, err)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatalf("up again: %v", err)
	}
}

// The BIOS without its password (76, v1.4 part 33d-3c) down: the problem removed cleared (since when too), another
// kept; up again.
func TestBIOSPasswordRemovedDown(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var acme string
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `WITH r AS (INSERT INTO records (company_id, serial, set_at) VALUES ($1, 'SN-1', now()), ($1, 'SN-2', now())
		                                   RETURNING id, serial)
		                        INSERT INTO bios_passwords (record_id, company_id, problem, problem_at)
		                        SELECT id, $1, CASE serial WHEN 'SN-1' THEN 'removed' ELSE 'maker' END, now() FROM r`, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(ctx, d.OwnerURL, 75); err != nil {
		t.Fatalf("down to 75: %v", err)
	}
	var problems string
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT string_agg(r.serial || ':' || b.problem || ':' || (b.problem_at IS NULL)::text, ',' ORDER BY r.serial)
		                         FROM bios_passwords b JOIN records r ON r.id = b.record_id`).Scan(&problems)
	}); err != nil || problems != "SN-1::true,SN-2:maker:false" {
		t.Fatalf("down to 75: %q %v", problems, err)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatalf("up again: %v", err)
	}
}

// A network's first discovery (71, v1.4 part 38d-2): a network discovered before has it from its devices kept (the
// first found), one never discovered none.
func TestDiscoveredBackfill(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	if err := store.MigrateTo(ctx, d.OwnerURL, 70); err != nil {
		t.Fatalf("down to 70: %v", err)
	}
	first := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	var office, lab string
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var acme string
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		for _, n := range []struct {
			subnet string
			to     *string
		}{{"192.168.10.0/24", &office}, {"192.168.20.0/24", &lab}} {
			if err := tx.QueryRow(ctx, `INSERT INTO networks (company_id, subnet, gateway_mac, first_seen, last_seen)
			                            VALUES ($1, $2, '00:16:3e:77:00:01', $3, $3) RETURNING id`, acme, n.subnet, first).Scan(n.to); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO network_devices (network_id, company_id, mac, ipv4, names, ports, first_seen, last_seen)
		                        VALUES ($1, $2, '00:11:22:00:00:01', '{}', '[]', '{}', $3, $3), ($1, $2, '00:11:22:00:00:02', '{}', '[]', '{}', $4, $4)`,
			office, acme, first, first.Add(time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	var got []*time.Time
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT discovered_at FROM networks WHERE id = ANY($1) ORDER BY subnet`, []string{office, lab})
		if err != nil {
			return err
		}
		got, err = pgx.CollectRows(rows, pgx.RowTo[*time.Time])
		return err
	}); err != nil || len(got) != 2 || got[0] == nil || !got[0].Equal(first) || got[1] != nil {
		t.Fatalf("%v %v", got, err)
	}
}

// 00072 gives each enrolled computer without a record its record (v1.4, part 33c-1): the serial number and model its
// inventory gives, a maker's placeholder none; a computer with a record keeps it alone.
func TestRecordsEveryComputer(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	if err := store.MigrateTo(ctx, d.OwnerURL, 71); err != nil {
		t.Fatalf("down to 71: %v", err)
	}
	pcs := []string{strings.Repeat("a1", 32), strings.Repeat("b2", 32), strings.Repeat("c3", 32), strings.Repeat("d4", 32)}
	var acme, kept string
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		for i, pc := range pcs {
			if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', $3)`,
				pc, acme, fmt.Sprintf("PC-%d", i)); err != nil {
				return err
			}
		}
		for pc, system := range map[string]string{pcs[0]: `{"serial": "  PF3 ABC12 ", "model": "ThinkPad  T14"}`,
			pcs[1]: `{"serial": "To be filled by O.E.M.", "model": "System Product Name"}`, pcs[3]: `{"serial": "000-00"}`} {
			if _, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
			                           VALUES ($1, $2, now(), now(), jsonb_build_object('system', $3::jsonb), '{}', '{}')`, pc, acme, system); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, `INSERT INTO records (company_id, computer_id, serial, notes, set_at) VALUES ($1, $2, 'OWN-1', 'kept', now())
		                         RETURNING id`, acme, pcs[2]).Scan(&kept)
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	got := map[string]string{}
	if err := d.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT computer_id, id::text = $2, serial, model, notes FROM records WHERE company_id = $1`, acme, kept)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pc, serial, model, notes string
			var same bool
			if err := rows.Scan(&pc, &same, &serial, &model, &notes); err != nil {
				return err
			}
			got[pc] = fmt.Sprintf("%v|%s|%s|%s", same, serial, model, notes)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{pcs[0]: "false|PF3 ABC12|ThinkPad T14|", pcs[1]: "false||System Product Name|",
		pcs[2]: "true|OWN-1||kept", pcs[3]: "false|||"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("records: %v", got)
	}
}

// The groups' edits (79, server-core/03) in place of 78's renames: up from 78, down to it (its renames again), and up
// from 78 as it was briefly written in place (group_edits already, no renames).
func TestGroupEditsUp(t *testing.T) {
	ctx := context.Background()
	d := storetest.NewDB(t)
	owner, err := pgx.Connect(ctx, d.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	columns := func() string {
		t.Helper()
		var cols string
		if err := owner.QueryRow(ctx, `SELECT coalesce(string_agg(table_name || '.' || column_name, ',' ORDER BY table_name, column_name), '')
		                               FROM information_schema.columns WHERE table_schema = current_schema()
		                               AND table_name IN ('next_states', 'drafts') AND column_name IN ('renames', 'group_edits')`).Scan(&cols); err != nil {
			t.Fatal(err)
		}
		return cols
	}
	const edits, renames = "drafts.group_edits,next_states.group_edits", "drafts.renames,next_states.renames"
	if got := columns(); got != edits {
		t.Fatalf("up: %s", got)
	}
	if err := store.MigrateTo(ctx, d.OwnerURL, 78); err != nil {
		t.Fatalf("down to 78: %v", err)
	}
	if got := columns(); got != renames {
		t.Fatalf("down to 78: %s", got)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil || columns() != edits {
		t.Fatalf("up again: %s %v", columns(), err)
	}
	if err := store.MigrateTo(ctx, d.OwnerURL, 78); err != nil {
		t.Fatalf("down to 78 again: %v", err)
	}
	if _, err := owner.Exec(ctx, `ALTER TABLE next_states DROP COLUMN renames, ADD COLUMN group_edits jsonb NOT NULL DEFAULT '[]';
		ALTER TABLE drafts DROP COLUMN renames, ADD COLUMN group_edits jsonb NOT NULL DEFAULT '[]'`); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, d.OwnerURL); err != nil || columns() != edits {
		t.Fatalf("up from 78 as briefly written: %s %v", columns(), err)
	}
}
