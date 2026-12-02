package alerts_test

import (
	"context"
	"errors"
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
		o, _, err := alerts.List(ctx, s, admin, acme, all, now.Add(-time.Hour), 100)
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
	_, ended, err := alerts.List(ctx, s, admin, acme, all, now, 100)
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
	_, recs, err := audit.Check(ctx, s, store.Who{Account: admin}, audit.CompanyChain(acme), nil)
	if err != nil || len(recs) != 1 || recs[0].Entry.Action != "alerts.set" || recs[0].Entry.Details["off_days"] != float64(4) {
		t.Fatalf("audited: %+v %v", recs, err)
	}
	if err := alerts.Evaluate(ctx, s, later.Add(2*time.Minute)); err != nil || len(open()) != 0 || events() != 10 {
		t.Fatalf("off turned off: %v %q %d", err, open(), events())
	}

	// A member sees the alerts of the computers chosen; another account none
	if _, ended, err := alerts.List(ctx, s, person, acme, func(c string) bool { return c == pcB }, now, 100); err != nil || len(ended) != 3 {
		t.Fatalf("OFFICE-02's: %d %v", len(ended), err)
	}
	var stranger string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('s@example.com', 'x') RETURNING id`).Scan(&stranger)
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := alerts.List(ctx, s, stranger, acme, all, now, 100); !errors.Is(err, alerts.ErrNotMember) {
		t.Fatalf("a stranger: %v", err)
	}
	if _, _, err := alerts.List(ctx, s, admin, acme, all, now, 2); err != nil {
		t.Fatal(err)
	} else if _, e, _ := alerts.List(ctx, s, admin, acme, all, now, 2); len(e) != 2 {
		t.Fatalf("at most 2: %d", len(e))
	}

	// Ended long ago: gone
	if err := alerts.Evaluate(ctx, s, later.Add(alerts.Keep+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, e, err := alerts.List(ctx, s, admin, acme, all, time.Time{}, 100); err != nil || len(e) != 0 {
		t.Fatalf("kept %d: %v", len(e), err)
	}
}
