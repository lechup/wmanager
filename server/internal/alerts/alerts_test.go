package alerts_test

import (
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

var now = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

// The conditions, by the defaults' thresholds: a computer not seen 3 days, a drive under 10 % and 15 GB, a restart
// pending 7 days, Defender (when it is the antivirus) with signatures over 3 days old, the hardware's health; nothing
// of a kind turned off, nothing but "not seen" without a report, nothing from a value of another kind.
func TestConditions(t *testing.T) {
	report := func() alerts.Facts {
		return alerts.Facts{Computer: "pc", LastContact: now.Add(-time.Hour),
			Inventory: map[string]any{
				"updates":        map[string]any{"reboot_pending": true},
				"defender":       map[string]any{"mode": "Normal"},
				"activation":     map[string]any{"licensed": false},
				"physical_disks": map[string]any{},
			},
			Now: map[string]any{
				"disks": map[string]any{"C:": map[string]any{"free_gb": 4.5, "free_pct": 3.0},
					"D:": map[string]any{"free_gb": 14.0, "free_pct": 20.0}, "E:": map[string]any{"free_gb": 100.0, "free_pct": 5.0},
					"F:": map[string]any{"free_gb": "1", "free_pct": 1.0}},
				"defender": map[string]any{"signature_age_days": 4.0},
			},
			PendingSince: now.Add(-8 * 24 * time.Hour)}
	}
	got := alerts.Conditions(alerts.Defaults(), report(), now)
	want := []alerts.Condition{{alerts.Disk, "C:", "4.5 GB (3 %)"}, {alerts.Restart, "", "2026-11-24"}, {alerts.Defender, "", "4"},
		{alerts.Health, "activation:", ""}}
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	f := report()
	f.LastContact = now.Add(-3 * 24 * time.Hour)
	f.PendingSince = now.Add(-6 * 24 * time.Hour)
	f.Now["defender"] = map[string]any{"signature_age_days": 3.0}
	f.Inventory["activation"] = map[string]any{"licensed": "no"}
	if got := alerts.Conditions(alerts.Defaults(), f, now); !slices.Equal(got, []alerts.Condition{{alerts.Off, "", "2026-11-29"},
		{alerts.Disk, "C:", "4.5 GB (3 %)"}}) {
		t.Fatalf("at the thresholds: %v", got)
	}
	f = report()
	f.Inventory["defender"] = map[string]any{"mode": "Passive mode"}
	f.Inventory["updates"] = map[string]any{"reboot_pending": false}
	if got := alerts.Conditions(alerts.Defaults(), f, now); len(got) != 2 {
		t.Fatalf("another antivirus, no restart pending: %v", got)
	}
	f = report()
	f.Now["last_boot"] = now.Add(-2 * 24 * time.Hour).Format(time.RFC3339)
	if got := alerts.Conditions(alerts.Defaults(), f, now); slices.ContainsFunc(got, func(c alerts.Condition) bool { return c.Kind == alerts.Restart }) {
		t.Fatalf("restarted 2 days ago, pending again: %v", got)
	}
	f.Now["last_boot"] = now.Add(-9 * 24 * time.Hour).Format(time.RFC3339)
	if got := alerts.Conditions(alerts.Defaults(), f, now); !slices.Contains(got, alerts.Condition{alerts.Restart, "", "2026-11-24"}) {
		t.Fatalf("restarted before it was pending: %v", got)
	}
	// What the report tells of: a part it lacks, or a value of another kind, nothing; a drive gone, its end
	f = report()
	for _, c := range []struct {
		kind, subject string
		want          bool
	}{{alerts.Off, "", true}, {alerts.Disk, "C:", true}, {alerts.Disk, "Z:", true}, {alerts.Disk, "F:", false},
		{alerts.Restart, "", true}, {alerts.Defender, "", true}, {alerts.Health, "activation:", true},
		{alerts.Health, "battery:", false}, {alerts.Health, "wear:Disk0", false}, {alerts.Health, "disk:Disk0", true}} {
		if got := alerts.Known(f, c.kind, c.subject); got != c.want {
			t.Errorf("known %s %s: %v", c.kind, c.subject, got)
		}
	}
	f.Now = map[string]any{"defender": map[string]any{"signature_age_days": nil}}
	if alerts.Known(f, alerts.Disk, "C:") || alerts.Known(f, alerts.Defender, "") || alerts.Known(alerts.Facts{}, alerts.Restart, "") {
		t.Error("no disks, Defender's age none, no report: known")
	}
	f.Inventory["defender"] = map[string]any{"mode": "Passive mode"}
	if !alerts.Known(f, alerts.Defender, "") {
		t.Error("another antivirus: known")
	}
	// Drives past MaxDrives: one condition says how many more; a long name cut (inventory.Bounded), still told of
	f = report()
	disks := map[string]any{}
	for i := range alerts.MaxDrives + 14 {
		disks[fmt.Sprintf("%02d:", i)] = map[string]any{"free_gb": 1.0, "free_pct": 1.0}
	}
	long := strings.Repeat("Z", 300)
	disks[long] = map[string]any{"free_gb": 1.0, "free_pct": 1.0}
	f.Now["disks"] = disks
	var drives []alerts.Condition
	for _, c := range alerts.Conditions(alerts.Defaults(), f, now) {
		if c.Kind == alerts.Disk {
			drives = append(drives, c)
		}
	}
	if len(drives) != alerts.MaxDrives+1 || drives[0].Subject != "00:" || drives[alerts.MaxDrives-1].Subject != fmt.Sprintf("%02d:", alerts.MaxDrives-1) ||
		drives[alerts.MaxDrives] != (alerts.Condition{alerts.Disk, "", "15"}) {
		t.Fatalf("the drives: %d %v", len(drives), drives[alerts.MaxDrives:])
	}
	disks = map[string]any{long: disks[long]}
	f.Now["disks"] = disks
	cut := inventory.Bounded(long)
	if got := alerts.Conditions(alerts.Defaults(), f, now); !slices.Contains(got, alerts.Condition{alerts.Disk, cut, "1 GB (1 %)"}) ||
		len(cut) > inventory.MaxName {
		t.Fatalf("a long name: %v", got)
	}
	if !alerts.Known(f, alerts.Disk, cut) || !alerts.Known(f, alerts.Disk, "") || !alerts.Known(f, alerts.Disk, "00:") {
		t.Error("a long name, the rest, a drive gone: not known")
	}
	disks[long] = map[string]any{"free_gb": "1", "free_pct": 1.0}
	if alerts.Known(f, alerts.Disk, cut) {
		t.Error("a long name's value of another kind: known")
	}
	for _, more := range []string{"diskmore:", "wearmore:", "certificatemore:"} {
		if alerts.Known(alerts.Facts{Inventory: map[string]any{}, Now: map[string]any{}}, alerts.Health, more) {
			t.Errorf("%s without its part: known", more)
		}
	}

	set := alerts.Defaults()
	set.Kinds = []string{alerts.Off}
	if got := alerts.Conditions(set, report(), now); len(got) != 0 {
		t.Fatalf("only off: %v", got)
	}
	f = alerts.Facts{Computer: "pc", LastContact: now.Add(-10 * 24 * time.Hour)}
	if got := alerts.Conditions(alerts.Defaults(), f, now); !slices.Equal(got, []alerts.Condition{{alerts.Off, "", "2026-11-22"}}) {
		t.Fatalf("without a report: %v", got)
	}
	set = alerts.Defaults()
	set.Kinds = nil
	if err := set.Check(); err != nil || set.Kinds == nil || len(set.Kinds) != 0 {
		t.Fatalf("none on: %#v %v", set.Kinds, err)
	}
	set.Kinds = []string{alerts.Action, alerts.Off, alerts.Off}
	if err := set.Check(); err != nil || !slices.Equal(set.Kinds, []string{alerts.Off, alerts.Action}) {
		t.Fatalf("the kinds in order, each once: %v %v", set.Kinds, err)
	}
	for _, bad := range []func(*alerts.Settings){func(s *alerts.Settings) { s.Kinds = []string{"other"} },
		func(s *alerts.Settings) { s.OffDays = 0 }, func(s *alerts.Settings) { s.DiskPct = 51 },
		func(s *alerts.Settings) { s.DiskGB = 1001 }, func(s *alerts.Settings) { s.RestartDays = 91 },
		func(s *alerts.Settings) { s.DefenderDays = -1 }} {
		s := alerts.Defaults()
		bad(&s)
		if err := s.Check(); !errors.Is(err, alerts.ErrBadSettings) {
			t.Errorf("%+v taken", s)
		}
	}
}

// Evaluated in the database: alerts open once for what is wrong and end when it is right again, each start and end
// an event; a run that failed since the alerts are evaluated is an alert ended at once, each once; the settings are
// an administrator's, in the audit log, and a kind turned off ends its alerts; a member sees those of the computers
// chosen; old ended alerts go.
func TestEvaluate(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin, person string
	pcA, pcB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &acme},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &person}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $3, 'admin'), ($2, $3, 'person')`,
			admin, person, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact)
		                        VALUES ($1, $3, '\x00', 'OFFICE-01', $4), ($2, $3, '\x00', 'OFFICE-02', $5)`,
			pcA, pcB, acme, now.Add(-time.Hour), now.Add(-5*24*time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	report := func(id string, at time.Time, freeGB float64, pending bool) {
		t.Helper()
		g, err := inventory.Parse([]byte(`{"version":1,"inventory":{"updates":{"reboot_pending":` + strconv.FormatBool(pending) +
			`}},"now":{"disks":{"C:":{"free_gb":` + strconv.FormatFloat(freeGB, 'f', -1, 64) + `,"free_pct":5}}}}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inventory.Take(ctx, s, computers.Computer{ID: id, Company: acme, Name: "x"}, g, at, time.Nanosecond); err != nil {
			t.Fatal(err)
		}
	}
	all := func(string) bool { return true }
	open := func() []string {
		t.Helper()
		o, _, err := alerts.List(ctx, s, admin, acme, all, all, now.Add(-time.Hour), 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range o {
			out = append(out, a.ComputerName+" "+a.Kind+" "+a.Subject+" "+a.Detail)
		}
		return out
	}
	events := func() (n int) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM alert_events WHERE company_id = $1`, acme).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// A job that failed before the alerts were first evaluated is no news
	exec(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, ended_at, exit_code, script)
	      VALUES ($1, 'old-job', $2, 'failed', $3, $4, 1, '\x`+strings.Repeat("00", 32)+`')`, acme, pcA, now.Add(time.Hour), now.Add(-time.Minute))
	report(pcA, now.Add(-10*24*time.Hour), 2, true)
	report(pcA, now.Add(-9*24*time.Hour), 3, true)
	if err := alerts.Evaluate(ctx, s, now); err != nil {
		t.Fatal(err)
	}
	if got := open(); !slices.Equal(got, []string{"OFFICE-01 disk C: 3 GB (5 %)", "OFFICE-01 restart  2026-11-22", "OFFICE-02 off  2026-11-27"}) {
		t.Fatalf("open: %q", got)
	}
	if n := events(); n != 3 {
		t.Fatalf("%d events", n)
	}
	// Again: nothing new
	if err := alerts.Evaluate(ctx, s, now.Add(time.Minute)); err != nil || events() != 3 || len(open()) != 3 {
		t.Fatalf("again: %v %d", err, events())
	}
	// A report without the disks' part (the computer couldn't read it): the drive's alert stays open
	g, err := inventory.Parse([]byte(`{"version":1,"inventory":{"updates":{"reboot_pending":true}},"now":{},"errors":{"disks":"WMI"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inventory.Take(ctx, s, computers.Computer{ID: pcA, Company: acme, Name: "x"}, g, now.Add(2*time.Minute), time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	if err := alerts.Evaluate(ctx, s, now.Add(3*time.Minute)); err != nil || events() != 3 || len(open()) != 3 {
		t.Fatalf("nothing told of the disks: %v %d %q", err, events(), open())
	}
	// A member's transaction neither changes nor removes alerts or settings (the server's own work)
	if err := s.Tx(ctx, store.Who{Account: admin}, func(tx pgx.Tx) error {
		for _, sql := range []string{`DELETE FROM alerts`, `UPDATE alerts SET detail = 'x'`, `DELETE FROM alert_settings`} {
			if tag, err := tx.Exec(ctx, sql); err != nil || tag.RowsAffected() != 0 {
				return fmt.Errorf("%s: %v %v", sql, tag, err)
			}
		}
		return nil
	}); err != nil || len(open()) != 3 {
		t.Fatalf("a member's writes: %v", err)
	}

	// Space freed and restarted: those end; a job and an action fail, a job is refused, a job is done
	later := now.Add(10 * time.Minute)
	report(pcA, later.Add(-time.Minute), 50, false)
	zero := `'\x` + strings.Repeat("00", 32) + `'`
	exec(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, ended_at, exit_code, reason, script) VALUES
	      ($1, 'j1', $2, 'failed', $4, $5, 3, '', `+zero+`), ($1, 'j2', $2, 'refused', $4, $5, NULL, 'the signature does not check', `+zero+`),
	      ($1, 'j3', $3, 'done', $4, $5, 0, '', `+zero+`), ($1, 'j4', $3, 'failed', $4, $5, NULL, '', `+zero+`)`,
		acme, pcA, pcB, later.Add(time.Hour), later.Add(-2*time.Minute))
	exec(`INSERT INTO action_runs (company_id, id, computer_id, action, params, requested_at, expires, status, ended_at, exit_code)
	      VALUES ($1, $2, $3, 'update-now', '{}', $4, $5, 'failed', $6, 2)`,
		acme, strings.Repeat("c", 32), pcB, later.Add(-time.Hour), later.Add(time.Hour), later.Add(-time.Minute))
	if err := alerts.Evaluate(ctx, s, later); err != nil {
		t.Fatal(err)
	}
	if got := open(); !slices.Equal(got, []string{"OFFICE-02 off  2026-11-27"}) {
		t.Fatalf("open after: %q", got)
	}
	_, ended, err := alerts.List(ctx, s, admin, acme, all, all, now, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range ended {
		got = append(got, a.ComputerName+" "+a.Kind+" "+a.Subject+" "+a.Detail)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"OFFICE-01 disk C: 3 GB (5 %)", "OFFICE-01 job j1 exit 3", "OFFICE-01 job j2 the signature does not check",
		"OFFICE-01 restart  2026-11-22", "OFFICE-02 action " + strings.Repeat("c", 32) + " update-now: exit 2", "OFFICE-02 job j4 failed"}) {
		t.Fatalf("ended: %q", got)
	}
	if n := events(); n != 3+2+4 {
		t.Fatalf("%d events: 2 ends, 4 runs", n)
	}
	if err := alerts.Evaluate(ctx, s, later.Add(time.Minute)); err != nil || events() != 9 {
		t.Fatalf("each run once: %v %d", err, events())
	}

	// The settings: the defaults, an administrator's only, checked, in the audit log; the kind off ends its alerts
	if set, err := alerts.SettingsOf(ctx, s, person, acme); err != nil || !set.SetAt.IsZero() || set.OffDays != 3 {
		t.Fatalf("the defaults: %+v %v", set, err)
	}
	set := alerts.Defaults()
	set.Kinds = []string{alerts.Disk, alerts.Job}
	if err := alerts.SetSettings(ctx, s, person, acme, set, later); !errors.Is(err, alerts.ErrNotAdmin) {
		t.Fatalf("a person: %v", err)
	}
	set.OffDays = 0
	if err := alerts.SetSettings(ctx, s, admin, acme, set, later); !errors.Is(err, alerts.ErrBadSettings) {
		t.Fatalf("0 days: %v", err)
	}
	set.OffDays = 4
	if err := alerts.SetSettings(ctx, s, admin, acme, set, later); err != nil {
		t.Fatal(err)
	}
	if got, err := alerts.SettingsOf(ctx, s, person, acme); err != nil || got.OffDays != 4 || !slices.Equal(got.Kinds, set.Kinds) {
		t.Fatalf("kept: %+v %v", got, err)
	}
	_, _, recs, err := audit.Check(ctx, s, store.Who{Account: admin}, audit.CompanyChain(acme), nil)
	if err != nil || len(recs) != 1 || recs[0].Entry.Action != "alerts.set" || recs[0].Entry.Details["off_days"] != float64(4) {
		t.Fatalf("audited: %+v %v", recs, err)
	}
	if err := alerts.Evaluate(ctx, s, later.Add(2*time.Minute)); err != nil || len(open()) != 0 || events() != 10 {
		t.Fatalf("off turned off: %v %q %d", err, open(), events())
	}

	// None on: kept as none
	if err := alerts.SetSettings(ctx, s, admin, acme, alerts.Settings{OffDays: 3, DiskPct: 10, DiskGB: 15, RestartDays: 7, DefenderDays: 3},
		later); err != nil {
		t.Fatal(err)
	}
	if got, err := alerts.SettingsOf(ctx, s, person, acme); err != nil || got.Kinds == nil || len(got.Kinds) != 0 {
		t.Fatalf("none on: %#v %v", got.Kinds, err)
	}
	if err := alerts.SetSettings(ctx, s, admin, acme, set, later); err != nil {
		t.Fatal(err)
	}

	// A member sees the alerts of the computers chosen; another account none
	if _, ended, err := alerts.List(ctx, s, person, acme, func(c string) bool { return c == pcB }, all, now, 100); err != nil || len(ended) != 3 {
		t.Fatalf("OFFICE-02's: %d %v", len(ended), err)
	}
	var stranger string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('s@example.com', 'x') RETURNING id`).Scan(&stranger)
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := alerts.List(ctx, s, stranger, acme, all, all, now, 100); !errors.Is(err, alerts.ErrNotMember) {
		t.Fatalf("a stranger: %v", err)
	}
	if _, _, err := alerts.List(ctx, s, admin, acme, all, all, now, 2); err != nil {
		t.Fatal(err)
	} else if _, e, _ := alerts.List(ctx, s, admin, acme, all, all, now, 2); len(e) != 2 {
		t.Fatalf("at most 2: %d", len(e))
	}

	// Ended past the company's period (90 days by default): gone at the day's deleting
	if err := (&retention.Keeper{Store: s}).Run(ctx, later.Add(90*retention.Day+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, e, err := alerts.List(ctx, s, admin, acme, all, all, time.Time{}, 100); err != nil || len(e) != 0 {
		t.Fatalf("kept %d: %v", len(e), err)
	}
	// A closed company's computers: no alert starts or ends, though none is seen (v1.3, requirement 26c); opened
	// again, as before
	far := later.Add(200 * retention.Day)
	exec(`INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'OFFICE-03', $3)`,
		strings.Repeat("c", 64), acme, far.Add(-time.Hour))
	report(strings.Repeat("c", 64), far.Add(-time.Hour), 1, false) // (its disk nearly full)
	was := events()
	exec(`UPDATE companies SET removal_announced_at = now(), removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1`, acme)
	exec(`UPDATE companies SET closed_at = now() WHERE id = $1`, acme)
	if err := alerts.Evaluate(ctx, s, far); err != nil || events() != was {
		t.Fatalf("closed: %d events %v", events()-was, err)
	}
	exec(`UPDATE companies SET closed_at = NULL, removal_announced_at = NULL, removal_close_on = NULL WHERE id = $1`, acme)
	if err := alerts.Evaluate(ctx, s, far); err != nil || events() == was {
		t.Fatalf("opened again: %d events %v", events()-was, err)
	}
}

// A certificate's alert stays the same one past the certificate's expiry; a computer removed ends its open alerts
// (an event each, for the sending), kept under its name for the administrators.
func TestCertificateAndRemoved(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	pc := strings.Repeat("c", 64)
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
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'OFFICE-09', $3)`,
			pc, acme, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	g, err := inventory.Parse([]byte(`{"version":1,"inventory":{"certificates":{"AB12":{"subject":"CN=vpn","not_after":"` +
		now.Add(10*24*time.Hour).Format(time.RFC3339) + `"}}},"now":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inventory.Take(ctx, s, computers.Computer{ID: pc, Company: acme, Name: "x"}, g, now, time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	all := func(string) bool { return true }
	list := func(at time.Time) (open, ended []alerts.Alert) {
		t.Helper()
		if err := alerts.Evaluate(ctx, s, at); err != nil {
			t.Fatal(err)
		}
		open, ended, err := alerts.List(ctx, s, admin, acme, all, all, now.Add(-time.Hour), 100)
		if err != nil {
			t.Fatal(err)
		}
		return open, ended
	}
	open, _ := list(now.Add(time.Minute))
	if len(open) != 1 || open[0].Subject != "certificate:CN=vpn" {
		t.Fatalf("expiring: %+v", open)
	}
	// Past its expiry (the computer still seen): the same alert
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET last_contact = $1`, now.Add(11*24*time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if open2, ended := list(now.Add(11 * 24 * time.Hour)); len(open2) != 1 || open2[0].ID != open[0].ID || len(ended) != 0 {
		t.Fatalf("expired: %+v %+v", open2, ended)
	}
	// Being reset (v1.3, 31): none, its alert ended; the mark off, the alert again
	setReset := func(at *time.Time) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE computers SET reset_at = $1`, at)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	at := now.Add(11 * 24 * time.Hour)
	setReset(&at)
	if openR, ended := list(at.Add(time.Second)); len(openR) != 0 || len(ended) != 1 {
		t.Fatalf("being reset: %+v %+v", openR, ended)
	}
	setReset(nil)
	if openR, _ := list(at.Add(2 * time.Second)); len(openR) != 1 || openR[0].ID == open[0].ID {
		t.Fatalf("not reset: %+v", openR)
	}
	// Removed: its alert ends, kept under its name
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM computers WHERE id = $1`, pc)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	open3, ended := list(now.Add(11*24*time.Hour + time.Minute))
	if len(open3) != 0 || len(ended) != 2 || ended[0].Computer != "" || ended[0].ComputerName != "OFFICE-09" {
		t.Fatalf("removed: %+v %+v", open3, ended)
	}
	var n int
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM alert_events WHERE ended`).Scan(&n)
	}); err != nil || n != 2 {
		t.Fatalf("its end: %d %v", n, err)
	}
	if _, ended, err := alerts.List(ctx, s, admin, acme, func(c string) bool { return c != "" }, all, now.Add(-time.Hour), 100); err != nil || len(ended) != 0 {
		t.Fatalf("a person's: %d %v", len(ended), err)
	}
}

// A report's own words can't stop a company's alerts: a certificate's subject of kilobytes (past what a row of an
// index holds) is cut, and many drives or certificates are the first so many and one alert of how many more; a
// computer whose alerts the database still refuses is left out, named in the error, the others' kept.
func TestEvaluateReportsBounded(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	pcA, pcB, pcC := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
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
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact)
		                        VALUES ($1, $4, '\x00', 'OFFICE-A', $5), ($2, $4, '\x00', 'BROKEN', $6), ($3, $4, '\x00', 'OFFICE-C', $6)`,
			pcA, pcB, pcC, acme, now, now.Add(-5*24*time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Random, so that it doesn't compress: 3.5 KB
	var long strings.Builder
	for long.WriteString("CN="); long.Len() < 3500; {
		long.WriteString(rand.Text())
	}
	certs := map[string]any{"F0": map[string]any{"subject": long.String(), "not_after": now.Add(10 * 24 * time.Hour).Format(time.RFC3339)}}
	for i := range inventory.MaxCertificates + 5 {
		certs[fmt.Sprintf("F%03d", i+1)] = map[string]any{"subject": fmt.Sprintf("CN=host%03d", i),
			"not_after": now.Add(5 * 24 * time.Hour).Format(time.RFC3339)}
	}
	disks := map[string]any{}
	for i := range alerts.MaxDrives + 4 {
		disks[fmt.Sprintf("%02d:", i)] = map[string]any{"free_gb": 1, "free_pct": 1}
	}
	body, err := json.Marshal(map[string]any{"version": 1, "inventory": map[string]any{"certificates": certs}, "now": map[string]any{"disks": disks}})
	if err != nil {
		t.Fatal(err)
	}
	g, err := inventory.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inventory.Take(ctx, s, computers.Computer{ID: pcA, Company: acme, Name: "x"}, g, now, time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	// Something of one computer's the database refuses
	su := storetest.Superuser(t, s)
	if _, err := su.Exec(ctx, `ALTER TABLE alerts ADD CONSTRAINT test_broken CHECK (computer_name <> 'BROKEN')`); err != nil {
		t.Fatal(err)
	}
	all := func(string) bool { return true }
	open := func() map[string][]alerts.Alert {
		t.Helper()
		o, _, err := alerts.List(ctx, s, admin, acme, all, all, now.Add(-time.Hour), 100)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]alerts.Alert{}
		for _, a := range o {
			out[a.ComputerName] = append(out[a.ComputerName], a)
			if len(a.Subject) > len("certificatemore:")+inventory.MaxName {
				t.Errorf("a subject of %d bytes", len(a.Subject))
			}
		}
		return out
	}
	events := func() (n int) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM alert_events WHERE company_id = $1`, acme).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	err = alerts.Evaluate(ctx, s, now.Add(time.Minute))
	if err == nil || !strings.Contains(err.Error(), "the computer "+pcB+" left out") || strings.Contains(err.Error(), pcA) {
		t.Fatalf("BROKEN's error: %v", err)
	}
	got := open()
	count := map[string]int{}
	for _, a := range got["OFFICE-A"] {
		if k := a.Kind; k == alerts.Health {
			count[a.HealthKind()]++
		} else {
			count[k]++
		}
		if a.Kind == alerts.Disk && a.Subject == "" && a.Detail != "4" || a.Subject == "certificatemore:" && a.Detail != "6" {
			t.Errorf("how many more: %+v", a)
		}
	}
	if len(got["BROKEN"]) != 0 || len(got["OFFICE-C"]) != 1 || count[alerts.Disk] != alerts.MaxDrives+1 ||
		count["certificate"] != inventory.MaxCertificates || count["certificatemore"] != 1 {
		t.Fatalf("open: %d %d %v", len(got["BROKEN"]), len(got["OFFICE-C"]), count)
	}
	// The same at the next turn; the computer no longer refused gets its alert
	n := events()
	if _, err := su.Exec(ctx, `ALTER TABLE alerts DROP CONSTRAINT test_broken`); err != nil {
		t.Fatal(err)
	}
	if err := alerts.Evaluate(ctx, s, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := open(); len(got["BROKEN"]) != 1 || len(got["OFFICE-A"]) != alerts.MaxDrives+1+inventory.MaxCertificates+1 || events() != n+1 {
		t.Fatalf("again: %d %d %d", len(got["BROKEN"]), len(got["OFFICE-A"]), events()-n)
	}
}

// The security events' alerts (v1.2, requirement 29): by default a change of the local Administrators, a log cleared
// and failed sign-ins over the threshold within its minutes (by the events' own times: a laptop's tried while off the
// network count when they come), once an hour of theirs; a new service, a USB drive and a new program once turned
// on; each event once, of the computers still there.
func TestEventAlerts(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	pcA, pcGone := strings.Repeat("a", 64), strings.Repeat("9", 64)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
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
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'OFFICE-01', $3)`,
			pcA, acme, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	record := int64(0)
	event := func(pc, kind, log string, id int, at, taken time.Time, fields string) {
		t.Helper()
		record++
		exec(`INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
		      VALUES ($1, $2, 'OFFICE-01', $3, $4, $5, $6, $7, $8, $9)`, acme, pc, kind, at, log, id, record, fields, taken)
	}
	signins := func(pc string, n int, from time.Time, every time.Duration, taken time.Time) {
		for i := range n {
			event(pc, "signin_failed", "Security", 4625, from.Add(time.Duration(i)*every), taken, `{"account":"(not an account)","logon_type":"2"}`)
		}
	}
	list := func() []string {
		t.Helper()
		_, ended, err := alerts.List(ctx, s, admin, acme, func(string) bool { return true }, func(string) bool { return true }, now.Add(-30*24*time.Hour), 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range ended {
			out = append(out, a.Kind+" "+a.Subject+" "+strings.ReplaceAll(a.Detail, "\t", "|"))
		}
		slices.Sort(out)
		return out
	}
	evaluate := func(at time.Time) {
		t.Helper()
		if err := alerts.Evaluate(ctx, s, at); err != nil {
			t.Fatal(err)
		}
	}
	evaluate(now) // since now: what came before is no news

	t1 := now.Add(time.Minute)
	event(pcA, "admins", "Security", 4732, now.Add(-time.Minute), t1, `{"action":"added","member":"OFFICE-01\\anna","member_sid":"S-1-5-21-1","by":"OFFICE-01\\tester"}`)
	event(pcA, "log_cleared", "Security", 1102, now.Add(-time.Minute), t1, `{"log":"Security","by":"OFFICE-01\\tester"}`)
	event(pcA, "service", "System", 7045, now.Add(-time.Minute), t1, `{"name":"Evil","program":"C:\\evil.exe","account":"LocalSystem"}`)
	event(pcA, "usb", "Microsoft-Windows-Partition/Diagnostic", 1006, now.Add(-time.Minute), t1, `{"maker":"Kingston","model":"DT","serial":"1234"}`)
	// Defender's detection: its 1116 and 1117 taken together, one alert
	threat := `{"threat":"Virus:DOS/EICAR_Test_File","severity":"5","path":"file:_C:\\x\\eicar.com","detection":"{7437A6C0}","action":"%s"}`
	event(pcA, "threat", "Microsoft-Windows-Windows Defender/Operational", 1116, now.Add(-2*time.Minute), t1, fmt.Sprintf(threat, "9"))
	event(pcA, "threat", "Microsoft-Windows-Windows Defender/Operational", 1117, now.Add(-time.Minute), t1, fmt.Sprintf(threat, "2"))
	event(pcGone, "admins", "Security", 4732, now.Add(-time.Minute), t1, `{"action":"added","member":"x","by":"y"}`) // a computer removed
	// A log cleared dropped over the limit (a flood before it)
	exec(`INSERT INTO security_event_drops (company_id, computer_id, hour, kind, count) VALUES ($1, $2, $3, 'log_cleared', 1), ($1, $2, $3, 'usb', 5),
	                                                                                     ($1, $2, $3, 'threat', 2)`,
		acme, pcA, t1.Truncate(time.Hour))
	// 11 within 10 minutes at 09:30; 10 within 10 minutes at 08:00 (not over); 11 three days ago, came now
	signins(pcA, 11, now.Add(-30*time.Minute), 30*time.Second, t1)
	signins(pcA, 10, now.Add(-2*time.Hour), 30*time.Second, t1)
	signins(pcA, 11, now.Add(-72*time.Hour+5*time.Minute), 50*time.Second, t1)
	evaluate(t1.Add(time.Minute))
	want := []string{
		"admins added:1 OFFICE-01\\anna|OFFICE-01\\tester",
		"log_cleared 2 Security|OFFICE-01\\tester",
		"log_cleared dropped:2026-12-02T10 1",
		"signins 2026-11-29T10 11",
		"signins 2026-12-02T09 11",
		"threat detection:{7437A6C0} Virus:DOS/EICAR_Test_File|file:_C:\\x\\eicar.com",
		"threat dropped:2026-12-02T10 2",
	}
	if got := list(); !slices.Equal(got, want) {
		t.Fatalf("the alerts:\n%q\nwant\n%q", got, want)
	}
	sent := func() (n int) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM alert_events WHERE company_id = $1`, acme).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	n := sent()
	// Again, more failed sign-ins in the same hour and another clearing dropped: no new alert, their counts as now
	signins(pcA, 3, now.Add(-20*time.Minute), time.Second, t1.Add(2*time.Minute))
	exec(`UPDATE security_event_drops SET count = 3 WHERE computer_id = $1 AND kind = 'log_cleared'`, pcA)
	// The detection's 1117 again, later (a computer's send given again): no new alert
	event(pcA, "threat", "Microsoft-Windows-Windows Defender/Operational", 1117, now, t1.Add(2*time.Minute), fmt.Sprintf(threat, "2"))
	evaluate(t1.Add(3 * time.Minute))
	want[2], want[4] = "log_cleared dropped:2026-12-02T10 3", "signins 2026-12-02T09 14"
	if got := list(); !slices.Equal(got, want) || sent() != n {
		t.Fatalf("again: %q, %d events (%d before)", got, sent(), n)
	}
	// A change of the Administrators without its action (the computer's words): a change, the evaluation goes on
	event(pcA, "admins", "Security", 4733, now, t1.Add(3*time.Minute), `{"member":"x"}`)
	evaluate(t1.Add(4 * time.Minute))
	want = append(want, fmt.Sprintf("admins changed:%d x|", record))
	slices.Sort(want)
	if got := list(); !slices.Equal(got, want) {
		t.Fatalf("no action: %q", got)
	}

	// The agent's refusals (v1.3): a state's alerts; a job's doesn't, as it has its own alert
	event(pcA, "refused", "wmanager", 1, now, t1.Add(4*time.Minute), `{"what":"state","why":"a signature that doesn't verify","statement":"ab","signer":"k"}`)
	stateSeq := record
	event(pcA, "refused", "wmanager", 1, now, t1.Add(4*time.Minute), `{"what":"job","why":"the job doesn't name this computer","statement":"cd","signer":"k"}`)
	evaluate(t1.Add(5 * time.Minute))
	want = append(want, fmt.Sprintf("refused %d state|a signature that doesn't verify", stateSeq))
	slices.Sort(want)
	if got := list(); !slices.Equal(got, want) {
		t.Fatalf("refusals: %q", got)
	}

	// A new service, a USB drive and a new program, turned on: those taken within the day alert too
	set := alerts.Defaults()
	set.Kinds = append(set.Kinds, alerts.Service, alerts.USB, alerts.Program)
	if err := alerts.SetSettings(ctx, s, admin, acme, set, t1); err != nil {
		t.Fatal(err)
	}
	g := func(programs string) *inventory.Given {
		t.Helper()
		if !strings.Contains(programs, "user_programs") {
			programs += `,"user_programs":{"C:\\Users\\jan":{}}`
		}
		r, err := inventory.Parse([]byte(`{"version":1,"inventory":{"programs":` + programs + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for i, p := range []string{`{"7-Zip":{"version":"24.08","publisher":null}}`,
		`{"7-Zip":{"version":"24.09","publisher":null},"Zoom":{"version":"6.2","publisher":"Zoom"},"Notes":{"version":null,"publisher":null}},` +
			`"user_programs":{"C:\\Users\\jan":{"Spotify":{"version":"1.2","publisher":null}}}`} {
		if _, err := inventory.Take(ctx, s, computers.Computer{ID: pcA, Company: acme, Name: "OFFICE-01"}, g(p), t1.Add(time.Duration(i+4)*time.Minute),
			time.Nanosecond); err != nil {
			t.Fatal(err)
		}
	}
	evaluate(t1.Add(10 * time.Minute))
	got := list()
	var progs []string
	for _, a := range got {
		if k, rest, _ := strings.Cut(a, " "); k == "program" {
			_, detail, _ := strings.Cut(rest, " ")
			progs = append(progs, detail)
		}
	}
	slices.Sort(progs)
	if !slices.Contains(got, "service 3 Evil|C:\\evil.exe") || !slices.Contains(got, "usb 4 Kingston DT|1234") ||
		!slices.Equal(progs, []string{"Notes", "Spotify 1.2 (C:\\Users\\jan)", "Zoom 6.2"}) || len(got) != len(want)+5 {
		t.Fatalf("turned on: %q", got)
	}
}

// The warranty's alert (v1.3, requirement 35): off unless turned on; from WarrantyDays before the end its computer's
// record names until that day, with or without an inventory.
func TestWarrantyCondition(t *testing.T) {
	on := alerts.Defaults()
	on.Kinds = append(on.Kinds, alerts.Warranty)
	day := func(d int) *time.Time {
		u := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, d)
		return &u
	}
	f := alerts.Facts{Computer: "pc", LastContact: now, WarrantyUntil: day(alerts.WarrantyDays)}
	if got := alerts.Conditions(alerts.Defaults(), f, now); len(got) != 0 {
		t.Errorf("off by default: %v", got)
	}
	for d, want := range map[int]bool{alerts.WarrantyDays + 1: false, alerts.WarrantyDays: true, 0: true, -1: false} {
		f.WarrantyUntil = day(d)
		got := alerts.Conditions(on, f, now)
		if has := slices.Contains(got, alerts.Condition{alerts.Warranty, "", f.WarrantyUntil.Format(time.DateOnly)}); has != want {
			t.Errorf("%d days ahead: %v", d, got)
		}
	}
}

// The warranty's alert from the database: the record of a computer whose warranty ends within WarrantyDays opens
// it, once the company turned it on.
func TestEvaluateWarranty(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	pc := strings.Repeat("c", 64)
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
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'OFFICE-01', $3)`,
			pc, acme, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO records (company_id, computer_id, warranty_until, set_at) VALUES ($1, $2, $3::date, now())`,
			acme, pc, now.AddDate(0, 0, 10).Format(time.DateOnly))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	kinds := func() []string {
		t.Helper()
		list, _, err := alerts.List(ctx, s, admin, acme, func(string) bool { return true }, func(string) bool { return true }, now, 0)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range list {
			if a.EndedAt == nil {
				out = append(out, a.Kind+" "+a.Detail)
			}
		}
		return out
	}
	if err := alerts.EvaluateCompany(ctx, s, acme, now); err != nil {
		t.Fatal(err)
	}
	if got := kinds(); len(got) != 0 {
		t.Fatalf("off by default: %v", got)
	}
	set := alerts.Defaults()
	set.Kinds = append(set.Kinds, alerts.Warranty)
	if err := alerts.SetSettings(ctx, s, admin, acme, set, now); err != nil {
		t.Fatal(err)
	}
	if err := alerts.EvaluateCompany(ctx, s, acme, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := kinds(); !slices.Equal(got, []string{"warranty " + now.AddDate(0, 0, 10).Format(time.DateOnly)}) {
		t.Fatalf("turned on: %v", got)
	}
}

// A warranty's alert of a computer without an inventory ends when the warranty is moved on.
func TestWarrantyEndsWithoutInventory(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	pc := strings.Repeat("d", 64)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`).Scan(&admin)
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin')`, admin, acme)
	exec(`INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'PC', $3)`, pc, acme, now)
	exec(`INSERT INTO records (company_id, computer_id, warranty_until, set_at) VALUES ($1, $2, $3::date, now())`, acme, pc, now.AddDate(0, 0, 3).Format(time.DateOnly))
	set := alerts.Defaults()
	set.Kinds = append(set.Kinds, alerts.Warranty)
	if err := alerts.SetSettings(ctx, s, admin, acme, set, now); err != nil {
		t.Fatal(err)
	}
	open := func() int {
		t.Helper()
		list, _, err := alerts.List(ctx, s, admin, acme, func(string) bool { return true }, func(string) bool { return true }, now, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, a := range list {
			if a.EndedAt == nil && a.Kind == alerts.Warranty {
				n++
			}
		}
		return n
	}
	if err := alerts.EvaluateCompany(ctx, s, acme, now); err != nil || open() != 1 {
		t.Fatalf("opened: %v %d", err, open())
	}
	exec(`UPDATE records SET warranty_until = warranty_until + 365 WHERE computer_id = $1`, pc)
	if err := alerts.EvaluateCompany(ctx, s, acme, now.Add(time.Minute)); err != nil || open() != 0 {
		t.Fatalf("still open after the warranty was moved on: %v %d", err, open())
	}
}

// An employee's account without a password of their own (v1.3, requirement 31): on by default; an alert once its
// account has been so PasswordAfter, each account its own.
func TestPasswordCondition(t *testing.T) {
	f := alerts.Facts{Computer: "pc", LastContact: now, Inventory: map[string]any{"local_accounts": map[string]any{}},
		PasswordSince: map[string]time.Time{"jk": now.Add(-alerts.PasswordAfter), "new": now.Add(-alerts.PasswordAfter + time.Minute)}}
	got := alerts.Conditions(alerts.Defaults(), f, now)
	if want := (alerts.Condition{alerts.Password, "jk", now.Add(-alerts.PasswordAfter).Format("2006-01-02 15:04")}); !slices.Equal(got, []alerts.Condition{want}) {
		t.Fatalf("on by default: %v", got)
	}
	off := alerts.Defaults()
	off.Kinds = slices.DeleteFunc(off.Kinds, func(k string) bool { return k == alerts.Password })
	if got := alerts.Conditions(off, f, now); len(got) != 0 {
		t.Fatalf("turned off: %v", got)
	}
	// A report's thousands: MaxAccounts, then one saying how many more; a name bounded
	long := strings.Repeat("0", 1000)
	f.PasswordSince = map[string]time.Time{long: now.Add(-alerts.PasswordAfter)}
	for i := range alerts.MaxAccounts + 1 {
		f.PasswordSince[fmt.Sprintf("a%03d", i)] = now.Add(-alerts.PasswordAfter)
	}
	got = alerts.Conditions(alerts.Defaults(), f, now)
	if len(got) != alerts.MaxAccounts+1 || got[0].Subject != inventory.Bounded(long) || len(got[0].Subject) > inventory.MaxName ||
		got[1].Subject != "a000" || got[alerts.MaxAccounts] != (alerts.Condition{alerts.Password, "", "2"}) {
		t.Fatalf("many: %d %d %v", len(got), len(got[0].Subject), got[len(got)-1])
	}
	if !alerts.Known(f, alerts.Password, "") || alerts.Known(alerts.Facts{Inventory: map[string]any{}}, alerts.Password, "jk") {
		t.Fatal("known: with the section, not without")
	}
}

// The alert from the inventory's reports: an enabled employee's local account without a password of their own
// ("password not required"), 24 hours from the report that first told it so; ended by its own password or its
// disabling; not an account without the mark, a disabled one, nor one in a shape no payload writes.
func TestEvaluatePassword(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin string
	pc := strings.Repeat("e", 64)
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
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', 'OFFICE-01', $3)`,
			pc, acme, now.Add(72*time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	emp := strings.Repeat("a", 32)
	reportRaw := func(at time.Time, raw string) {
		t.Helper()
		g, err := inventory.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inventory.Take(ctx, s, computers.Computer{ID: pc, Company: acme, Name: "OFFICE-01"}, g, at, time.Nanosecond); err != nil {
			t.Fatal(err)
		}
	}
	report := func(at time.Time, accounts string) {
		t.Helper()
		reportRaw(at, `{"version":1,"inventory":{"local_accounts":{`+accounts+`}}}`)
	}
	open := func(at time.Time) []string {
		t.Helper()
		if err := alerts.EvaluateCompany(ctx, s, acme, at); err != nil {
			t.Fatal(err)
		}
		list, _, err := alerts.List(ctx, s, admin, acme, func(string) bool { return true }, func(string) bool { return true }, at, 0)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range list {
			if a.EndedAt == nil && a.Kind == alerts.Password {
				out = append(out, a.Subject+" "+a.Detail)
			}
		}
		return out
	}
	// Not alerts: an account without the mark, a disabled one, a Microsoft account's, and shapes no payload writes
	other := `"hand":{"enabled":true,"password_required":false},` +
		`"off":{"enabled":false,"employee":"` + strings.Repeat("b", 32) + `","password_required":false},` +
		`"msa":{"enabled":true,"source":"MicrosoftAccount","employee":"` + strings.Repeat("c", 32) + `","password_required":false},` +
		`"odd":{"enabled":"true","employee":"` + strings.Repeat("d", 32) + `","password_required":false},` +
		`"num":{"enabled":true,"employee":1,"password_required":false},"obj":{"enabled":true,"employee":{},"password_required":false},` +
		`"scalar":5,"list":[1]`
	jk := func(enabled, required bool) string {
		return fmt.Sprintf(`"jk":{"enabled":%t,"employee":"%s","source":"Local","password_required":%t},`, enabled, emp, required) + other
	}
	report(now, other)
	t0 := now.Add(time.Hour) // made at the handover: the hourly run reads the inventory again
	report(t0, jk(true, false))
	if got := open(t0.Add(alerts.PasswordAfter - time.Minute)); len(got) != 0 {
		t.Fatalf("before 24 hours: %v", got)
	}
	if got := open(t0.Add(alerts.PasswordAfter)); !slices.Equal(got, []string{"jk " + t0.Format("2006-01-02 15:04")}) {
		t.Fatalf("after 24 hours: %v", got)
	}
	// A report of too many changes to keep each (a feature update's) doesn't hold it back; nor does one that
	// couldn't read the accounts
	t1 := t0.Add(alerts.PasswordAfter + time.Hour)
	var many []string
	for i := range 2100 {
		many = append(many, fmt.Sprintf(`"p%d":{"version":"1"}`, i))
	}
	reportRaw(t1, `{"version":1,"inventory":{"programs":{`+strings.Join(many, ",")+`},"local_accounts":{`+jk(true, false)+`}}}`)
	reportRaw(t1.Add(time.Hour), `{"version":1,"inventory":{},"errors":{"local_accounts":"Access denied"}}`)
	if got := open(t1.Add(time.Hour)); !slices.Equal(got, []string{"jk " + t0.Format("2006-01-02 15:04")}) {
		t.Fatalf("many changes, the accounts not read: %v", got)
	}
	// Disabled: ended; enabled again without a password: 24 hours from then
	t2 := t1.Add(2 * time.Hour)
	report(t2, jk(false, false))
	if got := open(t2); len(got) != 0 {
		t.Fatalf("disabled: %v", got)
	}
	t3 := t2.Add(time.Hour)
	report(t3, jk(true, false))
	if got := open(t3.Add(alerts.PasswordAfter - time.Minute)); len(got) != 0 {
		t.Fatalf("enabled again, before 24 hours: %v", got)
	}
	if got := open(t3.Add(alerts.PasswordAfter)); !slices.Equal(got, []string{"jk " + t3.Format("2006-01-02 15:04")}) {
		t.Fatalf("enabled again, after 24 hours: %v", got)
	}
	// Its own password ("password required" set by the hourly run): ended
	t4 := t3.Add(alerts.PasswordAfter + time.Hour)
	report(t4, jk(true, true))
	if got := open(t4); len(got) != 0 {
		t.Fatalf("its own password: %v", got)
	}
}
