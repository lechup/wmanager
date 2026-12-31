package retention_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

type fixture struct {
	t                         *testing.T
	s                         *store.Store
	acme, other, own          string
	admin, person, owner      string
	pcAcme, pcOther, pcOwnLok string
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if err := f.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), sql, args...); return err }); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) count(sql string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error { return tx.QueryRow(context.Background(), sql, args...).Scan(&n) }); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func newFixture(t *testing.T) *fixture {
	ctx := context.Background()
	f := &fixture{t: t, s: storetest.New(t), pcAcme: strings.Repeat("a", 64), pcOther: strings.Repeat("b", 64), pcOwnLok: strings.Repeat("c", 64)}
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &f.acme}, {`INSERT INTO companies (name) VALUES ('Other') RETURNING id`, &f.other},
			{`INSERT INTO companies (name) VALUES ('Own') RETURNING id`, &f.own},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &f.admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &f.person},
			{`INSERT INTO accounts (email, password_hash, is_owner) VALUES ('owner@example.com', 'x', true) RETURNING id`, &f.owner}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $3, 'admin'), ($1, $4, 'admin'), ($2, $3, 'person')`,
		f.admin, f.person, f.acme, f.own)
	f.exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $4, '\x00', 'ACME-01'), ($2, $5, '\x00', 'OTHER-01'),
	        ($3, $6, '\x00', 'OWN-01')`, f.pcAcme, f.pcOther, f.pcOwnLok, f.acme, f.other, f.own)
	f.exec(`INSERT INTO company_loki (company_id, url, login, token, set_at) VALUES ($1, 'https://logs.example.com', 'u', 't', now())`, f.own)
	return f
}

// A company's periods are its defaults until its administrators choose others within the owner's limits, which clamp
// them; a choice at its default is kept as none; each change in its audit log, the owner's in the server's.
func TestPeriods(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	now := time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)
	days := func(k retention.Kind) int {
		t.Helper()
		var d int
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) (err error) { d, err = retention.Days(ctx, tx, f.acme, k); return }); err != nil {
			t.Fatal(err)
		}
		return d
	}
	set, err := retention.Company(ctx, f.s, f.admin, f.acme, 90)
	if err != nil {
		t.Fatal(err)
	}
	want := map[retention.Kind]int{retention.Runs: 365, retention.Loki: 90, retention.Events: 365, retention.Inventory: 730,
		retention.Alerts: 90, retention.Addresses: 90, retention.Reports: 730, retention.Diagnostics: 14, retention.Leavers: 365,
		retention.Devices: 90, retention.Checks: 30, retention.ActivitySums: 730}
	if len(set.Periods) != len(want) || set.Periods[1].Kind != retention.Loki || set.BillingYears != 5 || set.OwnLoki || set.RanAt != nil {
		t.Fatalf("the defaults: %+v", set)
	}
	for _, p := range set.Periods {
		if p.Days != want[p.Kind] || p.Chosen != 0 {
			t.Errorf("%s: %+v", p.Kind, p)
		}
	}
	// Without the kit's Loki, no Loki's period
	if set, _ := retention.Company(ctx, f.s, f.admin, f.acme, 0); len(set.Periods) != len(want)-1 {
		t.Errorf("without Loki: %+v", set.Periods)
	}
	if _, err := retention.Company(ctx, f.s, f.person, f.acme, 90); !errors.Is(err, retention.ErrNotAdmin) {
		t.Errorf("a person reads: %v", err)
	}
	if err := retention.SetPeriods(ctx, f.s, f.person, f.acme, map[retention.Kind]int{retention.Runs: 60}, 90, now); !errors.Is(err, retention.ErrNotAdmin) {
		t.Errorf("a person sets: %v", err)
	}

	// Chosen within the limits; the events' at their default is no change
	if err := retention.SetPeriods(ctx, f.s, f.admin, f.acme, map[retention.Kind]int{retention.Runs: 30, retention.Loki: 7, retention.Events: 365}, 90, now); err != nil {
		t.Fatal(err)
	}
	if days(retention.Runs) != 30 || days(retention.Events) != 365 {
		t.Errorf("chosen: %d %d", days(retention.Runs), days(retention.Events))
	}
	recs, _, err := audit.Read(ctx, f.s, store.System, audit.CompanyChain(f.acme))
	if err != nil || len(recs) == 0 {
		t.Fatal(recs, err)
	}
	if e := recs[len(recs)-1].Entry; e.Action != "retention.set" || len(e.Details) != 2 || fmt.Sprint(e.Details["runs"]) != "30" {
		t.Errorf("the audit entry: %+v", e)
	}
	n := len(recs)
	if err := retention.SetPeriods(ctx, f.s, f.admin, f.acme, map[retention.Kind]int{retention.Runs: 30}, 90, now); err != nil {
		t.Fatal(err)
	}
	if recs, _, _ := audit.Read(ctx, f.s, store.System, audit.CompanyChain(f.acme)); len(recs) != n {
		t.Errorf("no change, an entry: %d", len(recs))
	}
	for k, d := range map[retention.Kind]int{retention.Runs: 29, retention.Loki: 91, retention.Diagnostics: 31, "nothing": 10} {
		var bad *retention.BadError
		if err := retention.SetPeriods(ctx, f.s, f.admin, f.acme, map[retention.Kind]int{k: d}, 90, now); !errors.As(err, &bad) || bad.Kind != k {
			t.Errorf("%s %d: %v", k, d, err)
		}
	}
	if err := retention.SetPeriods(ctx, f.s, f.admin, f.acme, map[retention.Kind]int{retention.Loki: 7}, 0, now); err == nil {
		t.Error("Loki's period without the kit's Loki taken")
	}

	// The owner's limits: only the owner's; they clamp the companies' periods
	if _, err := retention.OwnerLimits(ctx, f.s, f.admin, 90); !errors.Is(err, retention.ErrNotOwner) {
		t.Errorf("an administrator reads the limits: %v", err)
	}
	lim, err := retention.OwnerLimits(ctx, f.s, f.owner, 90)
	if err != nil || lim.Of[retention.Runs] != (retention.Limit{Least: 30, Most: 1825}) || lim.Of[retention.Loki] != (retention.Limit{Least: 7, Most: 90}) {
		t.Fatalf("the default limits: %+v %v", lim, err)
	}
	lim.Of[retention.Runs] = retention.Limit{Least: 60, Most: 400}
	lim.BillingYears = 7
	if err := retention.SetLimits(ctx, f.s, f.admin, lim, 90, now); !errors.Is(err, retention.ErrNotOwner) {
		t.Errorf("an administrator sets the limits: %v", err)
	}
	if err := retention.SetLimits(ctx, f.s, f.owner, lim, 90, now); err != nil {
		t.Fatal(err)
	}
	if days(retention.Runs) != 60 {
		t.Errorf("clamped to the owner's least: %d", days(retention.Runs))
	}
	srv, _, err := audit.Read(ctx, f.s, store.System, audit.ServerChain)
	if err != nil || len(srv) == 0 || srv[len(srv)-1].Entry.Action != "retention.limits" || len(srv[len(srv)-1].Entry.Details) != 2 {
		t.Errorf("the owner's entry: %+v %v", srv, err)
	}
	if set, _ := retention.Company(ctx, f.s, f.admin, f.acme, 90); set.BillingYears != 7 || set.Periods[0].Least != 60 || set.Periods[0].Chosen != 30 {
		t.Errorf("as the company sees it: %+v", set)
	}
	for _, c := range []struct {
		kind retention.Kind
		edit func(*retention.Limits)
	}{
		{retention.Loki, func(l *retention.Limits) { l.Of[retention.Loki] = retention.Limit{Least: 7, Most: 91} }},
		{retention.Events, func(l *retention.Limits) { l.Of[retention.Events] = retention.Limit{Least: 100, Most: 99} }},
		{retention.Alerts, func(l *retention.Limits) { l.Of[retention.Alerts] = retention.Limit{Least: 0, Most: 99} }},
		{retention.Reports, func(l *retention.Limits) { l.Of[retention.Reports] = retention.Limit{Least: 1, Most: 36601} }},
		{retention.Leavers, func(l *retention.Limits) { delete(l.Of, retention.Leavers) }},
		{retention.Billing, func(l *retention.Limits) { l.BillingYears = 0 }},
	} {
		l, _ := retention.OwnerLimits(ctx, f.s, f.owner, 90)
		c.edit(&l)
		var bad *retention.BadError
		if err := retention.SetLimits(ctx, f.s, f.owner, l, 90, now); !errors.As(err, &bad) || bad.Kind != c.kind {
			t.Errorf("%s: %v", c.kind, err)
		}
	}
	// Back to the defaults: nothing kept of the owner's
	lim.Of[retention.Runs], lim.BillingYears = retention.Limit{Least: 30, Most: 1825}, 5
	if err := retention.SetLimits(ctx, f.s, f.owner, lim, 90, now); err != nil {
		t.Fatal(err)
	}
	if n := f.count(`SELECT (SELECT count(*) FROM retention_limits) + (SELECT count(*) FROM retention_owner)`); n != 0 {
		t.Errorf("rows of the defaults kept: %d", n)
	}
	// Loki's most follows the kit's retention: a shorter one clamps a period chosen before
	if set, _ := retention.Company(ctx, f.s, f.admin, f.acme, 5); set.Periods[1].Days != 5 || set.Periods[1].Least != 5 {
		t.Errorf("a kit's retention of 5 days: %+v", set.Periods[1])
	}
}

// lokiFake is the kit's Loki as the Keeper sees it: the delete requests it takes, a tenant it refuses.
type lokiFake struct {
	mu      sync.Mutex
	asked   []*http.Request
	refuses string
}

func (l *lokiFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked = append(l.asked, r)
	if r.Header.Get("X-Scope-OrgID") == l.refuses {
		http.Error(w, "deletion is not available for this tenant", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// The Keeper deletes, once a day, what each company keeps past its own periods, and asks the kit's Loki to delete a
// company's lines older than its period when shorter than the kit's (not a company's with a Loki of its own); the
// billing's counts go after the owner's years.
func TestKeeper(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	now := time.Date(2027, 6, 15, 12, 0, 0, 0, time.UTC)
	ago := func(days int) time.Time { return now.Add(-time.Duration(days)*retention.Day - time.Hour) }
	// Acme keeps each kind its least (but the inventory's, 100 days), the others the defaults
	if err := retention.SetPeriods(ctx, f.s, f.admin, f.acme, map[retention.Kind]int{retention.Runs: 30, retention.Loki: 7,
		retention.Events: 90, retention.Inventory: 100, retention.Alerts: 30, retention.Addresses: 30, retention.Reports: 365,
		retention.Diagnostics: 1, retention.Leavers: 30, retention.Devices: 30, retention.Checks: 7}, 90, now); err != nil {
		t.Fatal(err)
	}
	if err := retention.SetPeriods(ctx, f.s, f.admin, f.own, map[retention.Kind]int{retention.Loki: 7}, 90, now); err != nil {
		t.Fatal(err)
	}
	type pc struct{ company, id string }
	for i, c := range []pc{{f.acme, f.pcAcme}, {f.other, f.pcOther}} {
		var network string
		var watched string
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `INSERT INTO networks (company_id, subnet, gateway_mac, first_seen, last_seen)
			                         VALUES ($1, '192.168.10.0/24', '00:16:3e:77:00:01', $2, $3) RETURNING id`, c.company, ago(400), ago(1)).Scan(&network); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `INSERT INTO watched_devices (network_id, company_id, name, address, added_at)
			                         VALUES ($1, $2, 'Printer', '192.168.10.7', $3) RETURNING id`, network, c.company, ago(400)).Scan(&watched)
		}); err != nil {
			t.Fatal(err)
		}
		for _, at := range []time.Time{ago(8), ago(1)} { // past Acme's 7 days of checks, and new
			f.exec(`INSERT INTO device_checks (device_id, company_id, at, answered, up) VALUES ($1, $2, $3, true, true)`, watched, c.company, at)
			// the link's measurements and the addresses the network was seen from (part 38c-2), by the same period
			f.exec(`INSERT INTO link_checks (network_id, company_id, at, target, sent, answered, dns, request)
			        VALUES ($1, $2, $3, 'server', 10, 0, 'none', 'failed')`, network, c.company, at)
			f.exec(`INSERT INTO network_addresses (network_id, company_id, address, first_seen, last_seen) VALUES ($1, $2, '203.0.113.9', $3, $3)`,
				network, c.company, at)
			// the minutes its computers reached the server and the outages they told (part 38c-2b)
			f.exec(`INSERT INTO network_reached (network_id, company_id, kind, began, ended) VALUES ($1, $2, 'alone', $3, $3)`, network, c.company, at)
			f.exec(`INSERT INTO network_outages (network_id, company_id, began, ended, back, fails, received_at) VALUES ($1, $2, $3, $4, $4, 2, $4)`,
				network, c.company, at.Add(-time.Hour), at)
		}
		for j, at := range []time.Time{ago(31), ago(1)} { // past Acme's 30 days, and new
			id := strings.Repeat(string(rune('0'+i)), 31) + string(rune('0'+j))
			f.exec(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, ended_at, script) VALUES ($1, $2, $3, 'done', $4, $4, $5)`,
				c.company, "job"+id, c.id, at, make([]byte, 32))
			f.exec(`INSERT INTO action_runs (company_id, id, computer_id, action, params, requested_at, expires, status, ended_at)
			        VALUES ($1, $2, $3, 'restart', '{}', $4, $4, 'done', $4)`, c.company, id, c.id, at)
			f.exec(`INSERT INTO action_files (company_id, id, computer_id, complete, created_at, expires) VALUES ($1, $2, $3, true, $4, $5)`,
				c.company, id, c.id, now.Add(-36*time.Hour), now.Add(13*retention.Day))
			f.exec(`INSERT INTO billing_computers (company_id, month, computer_id, computer_name, first_at) VALUES ($1, date_trunc('month', $2::timestamptz AT TIME ZONE 'UTC')::date, $3, 'PC', $2)`,
				c.company, ago(31+j*30), c.id)
			f.exec(`INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
			        VALUES ($1, $2, 'PC', 'usb', $3, 'System', 1, $4, '{}', $3)`, c.company, c.id, ago(91-j*90), j)
			f.exec(`INSERT INTO security_event_drops (company_id, computer_id, hour, kind, count) VALUES ($1, $2, $3, 'usb', 1)`, c.company, c.id, ago(91-j*90))
			f.exec(`INSERT INTO security_event_gaps (company_id, computer_id, log, first, last, received_at) VALUES ($1, $2, 'System', $3, $3, $4)`,
				c.company, c.id, j, ago(91-j*90))
			f.exec(`INSERT INTO inventory_changes (computer_id, company_id, at, path, kind) VALUES ($1, $2, $3, '{os}', 'changed')`, c.id, c.company, ago(101-j*100))
			f.exec(`INSERT INTO alerts (company_id, computer_id, computer_name, kind, started_at, ended_at) VALUES ($1, $2, 'PC', 'offline', $3, $3)`,
				c.company, c.id, ago(31-j*30))
			f.exec(`INSERT INTO computer_addresses (company_id, computer_id, computer_name, address, first_seen, last_seen, ended_at)
			        VALUES ($1, $2, 'PC', '203.0.113.5', $3, $3, $3)`, c.company, c.id, ago(31-j*30))
			f.exec(`INSERT INTO compliance_reports (company_id, month, made_at, lang, pdf, csv) VALUES ($1, $2, $3, 'en', '', '')`,
				c.company, time.Date(2026+j, 5, 1, 0, 0, 0, 0, time.UTC), now) // past Acme's year, and new
			f.exec(`INSERT INTO employees (company_id, name, left_on, created_at) VALUES ($1, 'Left', $2, $3)`, c.company, ago(31-j*30), now)
			f.exec(`INSERT INTO network_devices (network_id, company_id, mac, ipv4, names, ports, first_seen, last_seen)
			        VALUES ($1, $2, $3, '{192.168.10.7}', '[]', '{}', $4, $4)`, network, c.company, "00:80:77:12:34:5"+itoa(int64(j)), at)
			f.exec(`INSERT INTO network_random (network_id, company_id, day, random) VALUES ($1, $2, $3::date, 4)`,
				network, c.company, at.UTC().Format(time.DateOnly))
		}
		f.exec(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors) VALUES ($1, $2, $3, $3, '{}', '{}', '{}')`,
			c.id, c.company, ago(400))
		f.exec(`INSERT INTO employees (company_id, name, account, account_made, left_on, created_at) VALUES ($1, 'Made', 'made', true, $2, $3)`,
			c.company, ago(400), now)
		f.exec(`INSERT INTO billing_counts (company_id, company_name, month, kind, n) VALUES ($1, 'X', '2022-04-01', 'jobs', 1), ($1, 'X', '2022-07-01', 'jobs', 1)`, c.company)
	}

	fake := &lokiFake{}
	lk := httptest.NewServer(fake)
	defer lk.Close()
	k := &retention.Keeper{Store: f.s, LokiURL: lk.URL, LokiKeep: 90}
	if err := k.Run(ctx, now); err != nil {
		t.Fatal(err)
	}
	of := func(table, company string) int {
		return f.count(`SELECT count(*) FROM `+table+` WHERE company_id = $1`, company)
	}
	for _, table := range []string{"job_runs", "action_runs", "billing_computers", "security_events", "security_event_drops",
		"security_event_gaps", "inventory_changes", "alerts", "computer_addresses", "compliance_reports", "network_devices",
		"network_random", "device_checks", "link_checks", "network_addresses", "network_reached", "network_outages"} {
		if a, o := of(table, f.acme), of(table, f.other); a != 1 || o != 2 {
			t.Errorf("%s: Acme %d (1), Other %d (2)", table, a, o)
		}
	}
	// A run's file went with it; one of the new run past Acme's day of diagnostics; Other's kept 14 days from their start
	if a, o := of("action_files", f.acme), of("action_files", f.other); a != 0 || o != 2 {
		t.Errorf("the files: Acme %d, Other %d", a, o)
	}
	if n := f.count(`SELECT count(*) FROM action_files WHERE company_id = $1 AND expires = created_at + interval '14 days'`, f.other); n != 2 {
		t.Errorf("Other's files' expiry: %d", n)
	}
	// The one who left past the period went; the one with an account made stays
	if a, o := of("employees", f.acme), of("employees", f.other); a != 2 || o != 3 {
		t.Errorf("the employees: Acme %d (2), Other %d (3)", a, o)
	}
	var first time.Time
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT first_at FROM inventories WHERE company_id = $1`, f.acme).Scan(&first)
	}); err != nil || !first.Equal(retention.Cut(now, 100)) {
		t.Errorf("what Acme's history knows from: %v %v", first, err)
	}
	// The owner's 5 years: April 2022 gone, July kept
	if n := f.count(`SELECT count(*) FROM billing_counts`); n != 2 {
		t.Errorf("the billing's counts: %d", n)
	}

	// Loki: Acme's lines older than its 7 days (Other's 90 are the kit's; Own's go to its own Loki)
	if len(fake.asked) != 1 {
		t.Fatalf("Loki asked %d times", len(fake.asked))
	}
	r := fake.asked[0]
	q := r.URL.Query()
	if r.Method != http.MethodPost || r.URL.Path != "/loki/api/v1/delete" || r.Header.Get("X-Scope-OrgID") != f.acme ||
		q.Get("query") != `{computer=~".+"}` || q.Get("end") != itoa(retention.Cut(now, 7).Unix()) ||
		q.Get("start") != itoa(now.Add(-91*retention.Day).Unix()) {
		t.Errorf("the request: %s %s %v", r.Method, r.URL, r.Header)
	}
	set, err := retention.Company(ctx, f.s, f.admin, f.acme, 90)
	if err != nil || set.RanAt == nil || !set.RanAt.Equal(now) || set.LokiAt == nil || set.LokiError != "" {
		t.Errorf("Acme's after: %+v %v", set, err)
	}
	if set, _ := retention.Company(ctx, f.s, f.admin, f.own, 90); !set.OwnLoki || set.LokiAt != nil {
		t.Errorf("Own's after: %+v", set)
	}

	// Once a day: an hour on, nothing; a day on, again (and Loki's refusal kept for the page)
	f.exec(`INSERT INTO alerts (company_id, computer_id, computer_name, kind, started_at, ended_at) VALUES ($1, $2, 'PC', 'offline', $3, $3)`,
		f.acme, f.pcAcme, ago(40))
	if err := k.Run(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if of("alerts", f.acme) != 2 || len(fake.asked) != 1 {
		t.Errorf("an hour on: %d alerts, %d requests", of("alerts", f.acme), len(fake.asked))
	}
	fake.refuses = f.acme
	if err := k.Run(ctx, now.Add(retention.Day)); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("Loki's refusal: %v", err)
	}
	if of("alerts", f.acme) != 1 {
		t.Errorf("a day on: %d alerts (1)", of("alerts", f.acme))
	}
	if set, _ := retention.Company(ctx, f.s, f.admin, f.acme, 90); !strings.Contains(set.LokiError, "deletion is not available") {
		t.Errorf("Loki's answer kept: %q", set.LokiError)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
