package alerts_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/safehttp"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// The networks' alerts (v1.4, part 38d): off until turned on; a watched device down DeviceDown from its first check
// after it was last up to its newest, a printer's supply below SupplyBelow %; each ends when known gone (the device up
// again, the supply refilled or gone from the read), its device unwatched, its network removed or its kind turned
// off, and stays while not known (no read); seen by those who see the network; an event each, with the network.
func TestNetworkAlerts(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	var acme, globex, admin, office, lab, other, printer, sw, nas, theirs string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
			to   *string
		}{
			{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, nil, &acme},
			{`INSERT INTO companies (name) VALUES ('Globex') RETURNING id`, nil, &globex},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, nil, &admin},
		} {
			if err := tx.QueryRow(ctx, q.sql, q.args...).Scan(q.to); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin')`, admin, acme); err != nil {
			return err
		}
		for _, n := range []struct {
			company, subnet, name string
			to                    *string
		}{{acme, "192.168.10.0/24", "Office", &office}, {acme, "192.168.20.0/24", "", &lab}, {globex, "10.0.0.0/24", "Theirs", &other}} {
			if err := tx.QueryRow(ctx, `INSERT INTO networks (company_id, subnet, gateway_mac, name, first_seen, last_seen)
			                            VALUES ($1, $2, '00:16:3e:77:00:01', $3, $4, $4) RETURNING id`, n.company, n.subnet, n.name, now).
				Scan(n.to); err != nil {
				return err
			}
		}
		for _, d := range []struct {
			company, network, name, address string
			to                              *string
		}{{acme, office, "Printer", "192.168.10.20/32", &printer}, {acme, office, "Switch", "192.168.10.2/32", &sw},
			{acme, lab, "NAS", "192.168.20.5/32", &nas}, {globex, other, "Their switch", "10.0.0.2/32", &theirs}} {
			if err := tx.QueryRow(ctx, `INSERT INTO watched_devices (network_id, company_id, name, address, added_at)
			                            VALUES ($1, $2, $3, $4, $5) RETURNING id`, d.network, d.company, d.name, d.address, now).Scan(d.to); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check := func(device string, ago time.Duration, up bool) {
		t.Helper()
		company := acme
		if device == theirs {
			company = globex
		}
		exec(`INSERT INTO device_checks (device_id, company_id, at, answered, up) VALUES ($1, $2, $3, $4, $4)`, device, company, now.Add(-ago), up)
	}
	read := func(device, supplies string) {
		t.Helper()
		if supplies == "" {
			exec(`UPDATE watched_devices SET snmp_read = NULL, snmp_read_at = NULL WHERE id = $1`, device)
			return
		}
		exec(`UPDATE watched_devices SET snmp = 'printers', snmp_read = jsonb_build_object('supplies', $2::jsonb), snmp_read_at = $3 WHERE id = $1`,
			device, supplies, now)
	}
	// The switch down 15 minutes (up before), the printer down 5 (never up), the NAS never checked; Globex's down long
	check(sw, 30*time.Minute, true)
	for _, ago := range []time.Duration{20 * time.Minute, 10 * time.Minute, 5 * time.Minute} {
		check(sw, ago, false)
	}
	check(printer, 10*time.Minute, false)
	check(printer, 5*time.Minute, false)
	check(theirs, time.Hour, false)
	check(theirs, time.Minute, false)
	read(printer, `[{"name": "Black toner", "level": 5, "max": 100}, {"name": "Cyan", "level": 50, "max": 100},
	                {"name": "Waste", "level": -3, "max": -2}, {"name": "Drum", "level": 0, "max": 0}]`)

	type row struct{ network, networkName, device, kind, subject, detail string }
	open := func(at time.Time, network func(string) bool) []row {
		t.Helper()
		if err := alerts.Evaluate(ctx, s, at); err != nil {
			t.Fatal(err)
		}
		o, _, err := alerts.List(ctx, s, admin, acme, func(string) bool { return true }, network, at, 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []row
		for _, a := range o {
			if a.Computer != "" {
				t.Fatalf("a computer's: %+v", a)
			}
			out = append(out, row{a.Network, a.NetworkName, a.DeviceName, a.Kind, a.Subject, a.Detail})
		}
		return out
	}
	all := func(string) bool { return true }
	// Off by default: none
	if got := open(now, all); len(got) != 0 {
		t.Fatalf("off: %+v", got)
	}
	set := alerts.Defaults()
	set.Kinds = append(set.Kinds, alerts.Device, alerts.Supply)
	if err := alerts.SetSettings(ctx, s, admin, acme, set, now); err != nil {
		t.Fatal(err)
	}
	got := open(now, all)
	want := []row{{office, "Office", "Printer", alerts.Supply, printer + ":0:Black toner", "Black toner\t5"}, {office, "Office", "Switch", alerts.Device, sw, ""}}
	slices.SortFunc(got, func(a, b row) int { return strings.Compare(a.device, b.device) })
	if !slices.Equal(got, want) {
		t.Fatalf("open: %+v", got)
	}
	// Seen by those who see the network only
	if got := open(now, func(n string) bool { return n == lab }); len(got) != 0 {
		t.Fatalf("not seen: %+v", got)
	}

	// The printer down 15 minutes now (never up), its Cyan low; the switch up again; the Black's read refilled
	at := now.Add(10 * time.Minute)
	check(printer, -10*time.Minute, false)
	check(sw, -9*time.Minute, true)
	read(printer, `[{"name": "Black toner", "level": 80, "max": 100}, {"name": "Cyan", "level": 9, "max": 100}]`)
	got = open(at, all)
	slices.SortFunc(got, func(a, b row) int { return strings.Compare(a.kind+a.subject, b.kind+b.subject) })
	if !slices.Equal(got, []row{{office, "Office", "Printer", alerts.Device, printer, ""}, {office, "Office", "Printer", alerts.Supply, printer + ":1:Cyan", "Cyan\t9"}}) {
		t.Fatalf("later: %+v", got)
	}
	// No read now: the supply's stays; a read without it: it ends
	read(printer, "")
	if got := open(at, all); len(got) != 2 {
		t.Fatalf("no read: %+v", got)
	}
	read(printer, `[{"name": "Black toner", "level": 80, "max": 100}]`)
	if got := open(at, all); len(got) != 1 || got[0].kind != alerts.Device {
		t.Fatalf("the supply gone: %+v", got)
	}
	// Low in a read an hour old (its SNMP failing since): none opens
	exec(`UPDATE watched_devices SET snmp_read = '{"supplies": [{"name": "Cyan", "level": 9, "max": 100}]}', snmp_read_at = $2 WHERE id = $1`,
		printer, at.Add(-time.Hour))
	if got := open(at, all); len(got) != 1 {
		t.Fatalf("an old read: %+v", got)
	}
	// Low again: a new one; a level the printer doesn't tell: it stays; the SNMP secret taken away: it ends
	read(printer, `[{"name": "Black toner", "level": 80, "max": 100}, {"name": "Cyan", "level": 9, "max": 100}]`)
	if got := open(at, all); len(got) != 2 {
		t.Fatalf("low again: %+v", got)
	}
	read(printer, `[{"name": "Black toner", "level": 80, "max": 100}, {"name": "Cyan", "level": -2, "max": 100}]`)
	if got := open(at, all); len(got) != 2 {
		t.Fatalf("not told: %+v", got)
	}
	exec(`UPDATE watched_devices SET snmp = NULL, snmp_read = NULL, snmp_read_at = NULL WHERE id = $1`, printer)
	if got := open(at, all); len(got) != 1 || got[0].kind != alerts.Device {
		t.Fatalf("the secret taken away: %+v", got)
	}
	// The device kind off: it ends; on again, it opens again; the device unwatched: it ends
	set.Kinds = slices.DeleteFunc(slices.Clone(set.Kinds), func(k string) bool { return k == alerts.Device })
	if err := alerts.SetSettings(ctx, s, admin, acme, set, at); err != nil {
		t.Fatal(err)
	}
	if got := open(at, all); len(got) != 0 {
		t.Fatalf("turned off: %+v", got)
	}
	set.Kinds = append(set.Kinds, alerts.Device)
	if err := alerts.SetSettings(ctx, s, admin, acme, set, at); err != nil {
		t.Fatal(err)
	}
	if got := open(at, all); len(got) != 1 {
		t.Fatalf("on again: %+v", got)
	}
	exec(`DELETE FROM watched_devices WHERE id = $1`, printer)
	if got := open(at, all); len(got) != 0 {
		t.Fatalf("unwatched: %+v", got)
	}
	// The NAS down 15 minutes; its network removed: it ends (as a removed computer's)
	check(nas, 0, false)
	check(nas, -15*time.Minute, false)
	if got := open(at.Add(15*time.Minute), all); len(got) != 1 || got[0].networkName != "192.168.20.0/24" || got[0].device != "NAS" {
		t.Fatalf("the NAS: %+v", got)
	}
	exec(`DELETE FROM networks WHERE id = $1`, lab)
	if got := open(at.Add(15*time.Minute), all); len(got) != 0 {
		t.Fatalf("its network removed: %+v", got)
	}

	// The night: the switch down at +30, its computers off, down again at +120 and +130: not watched all along, 10
	// minutes down; at +135, 15 minutes; its newest check an hour old, the kind turned on: none opens, one open stays
	for _, m := range []time.Duration{30, 120, 130} {
		check(sw, -m*time.Minute, false)
	}
	if got := open(now.Add(130*time.Minute), all); len(got) != 0 {
		t.Fatalf("the night: %+v", got)
	}
	check(sw, -135*time.Minute, false)
	if got := open(now.Add(136*time.Minute), all); len(got) != 1 || got[0].device != "Switch" {
		t.Fatalf("down 15 minutes after the night: %+v", got)
	}
	if got := open(now.Add(200*time.Minute), all); len(got) != 1 {
		t.Fatalf("no new check: %+v", got)
	}
	set.Kinds = slices.DeleteFunc(slices.Clone(set.Kinds), func(k string) bool { return k == alerts.Device })
	if err := alerts.SetSettings(ctx, s, admin, acme, set, now); err != nil {
		t.Fatal(err)
	}
	if got := open(now.Add(200*time.Minute), all); len(got) != 0 {
		t.Fatalf("off: %+v", got)
	}
	set.Kinds = append(set.Kinds, alerts.Device)
	if err := alerts.SetSettings(ctx, s, admin, acme, set, now); err != nil {
		t.Fatal(err)
	}
	if got := open(now.Add(200*time.Minute), all); len(got) != 0 {
		t.Fatalf("its newest check an hour old: %+v", got)
	}
	// Down 45 minutes, its checks 15 apart (those of the last 30 read): it opens
	for _, m := range []time.Duration{210, 225, 240, 255} {
		check(sw, -m*time.Minute, false)
	}
	if got := open(now.Add(256*time.Minute), all); len(got) != 1 {
		t.Fatalf("down 45 minutes: %+v", got)
	}

	// Globex's: none (not turned on), and none of Acme's events name Globex; each event has its network
	var events, named int
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE data->>'network_name' <> '' AND data->>'device_name' <> '')
		                         FROM company_events WHERE type = 'alert' AND company_id = $1`, acme).Scan(&events, &named)
	}); err != nil || events != 17 || named != 17 {
		t.Fatalf("events: %d, named %d, %v", events, named, err)
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE company_id = $1`, globex).Scan(&events)
	}); err != nil || events != 0 {
		t.Fatalf("Globex's: %d, %v", events, err)
	}
}

// A network's alert sent: the e-mail's line names its network, the webhook's alert has its network and device, its
// computer's fields empty.
func TestSendNetworkAlert(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin, office string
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
		return tx.QueryRow(ctx, `INSERT INTO networks (company_id, subnet, gateway_mac, name, first_seen, last_seen)
		                         VALUES ($1, '192.168.10.0/24', '00:16:3e:77:00:01', 'Office', $2, $2) RETURNING id`, acme, now).Scan(&office)
	}); err != nil {
		t.Fatal(err)
	}
	rc := newReceiver(t)
	_, secret, err := alerts.AddWebhook(ctx, s, admin, acme, rc.srv.URL+"/hook", now)
	if err != nil {
		t.Fatal(err)
	}
	rc.secret = secret
	set := alerts.Defaults()
	set.Emails, set.Lang = []string{"it@example.com"}, "pl"
	if err := alerts.SetSettings(ctx, s, admin, acme, set, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			WITH a AS (INSERT INTO alerts (company_id, computer_name, network_id, network_name, device_name, kind, subject, detail, started_at)
			           VALUES ($1, '', $2, 'Office', 'Printer', 'supply', 'x:0:Black', 'Black'||chr(9)||'5', $3) RETURNING id)
			INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, $3 FROM a`, acme, office, now.Add(time.Minute))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	m := &fakeMail{}
	sender := &alerts.Sender{Store: s, Mail: m, Client: safehttp.Guard(rc.srv.Client(), true),
		Text:     func(lang string, a alerts.Alert) string { return a.DeviceName + ":" + a.Kind },
		Words:    func(lang, key string, args ...any) string { return key },
		PanelURL: "https://wm.example.com"}
	if err := sender.Send(ctx, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(m.sent) != 1 || !strings.Contains(m.sent[0], "\n  Office — Printer:supply (") {
		t.Fatalf("the e-mail: %q", m.sent)
	}
	if len(rc.bodies) != 1 || len(rc.bodies[0].Events) != 1 {
		t.Fatalf("the webhook: %+v", rc.bodies)
	}
	a := rc.bodies[0].Events[0].Alert
	if a.Network == nil || *a.Network != (alerts.WebhookNetwork{ID: office, Name: "Office", Device: "Printer"}) || a.Computer.ID != "" ||
		a.Computer.Name != "" || a.Kind != "supply" || a.Detail != "Black\t5" {
		t.Fatalf("the webhook's alert: %+v", a)
	}
}

// A network's link and new devices (v1.4, part 38d): the link losing pings, its newest 3 checks within 20 minutes
// losing over 5 % together (3 pings at least) while the hop answered within a day, ended when they lose 2 % or less
// (between, it stays), or with no checks for a day; none for a hop that never answers; the link down, one alert for
// the outages judged so that overlap (none again for one judged later), 10 of a network a day at most; an unknown
// device found after the network's first discovery (not one marked known, nor a company's computer; its devices all
// pruned since too), at most 20 of a network at a time, then one of how many more, those never alerted after.
func TestLinkAndNewDeviceAlerts(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	var acme, admin, office, lab string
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
		for _, n := range []struct {
			subnet, name string
			to           *string
		}{{"192.168.10.0/24", "Office", &office}, {"192.168.20.0/24", "", &lab}} {
			if err := tx.QueryRow(ctx, `INSERT INTO networks (company_id, subnet, gateway_mac, name, first_seen, last_seen)
			                            VALUES ($1, $2, '00:16:3e:77:00:01', $3, $4, $4) RETURNING id`, acme, n.subnet, n.name, now.Add(-48*time.Hour)).
				Scan(n.to); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	set := alerts.Defaults()
	set.Kinds = append(set.Kinds, alerts.Link, alerts.NewDevice)
	if err := alerts.SetSettings(ctx, s, admin, acme, set, now); err != nil {
		t.Fatal(err)
	}
	// The company's alerts first evaluated 2 hours before
	if err := alerts.Evaluate(ctx, s, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	linkCheck := func(network string, at time.Time, answered int) {
		t.Helper()
		hop := any(nil)
		if answered > 0 {
			hop = "100.64.0.1/32"
		}
		rtt := any(nil)
		if answered > 0 {
			rtt = 5
		}
		exec(`INSERT INTO link_checks (network_id, company_id, at, target, hop, sent, answered, rtt, rtt_max, dns, request)
		      VALUES ($1, $2, $3, 'server', $4, 10, $5, $6, $6, 'none', 'failed')`, network, acme, at, hop, answered, rtt)
	}
	type row struct{ network, name, device, kind, subject, detail string }
	list := func(at time.Time) (open, ended []row) {
		t.Helper()
		if err := alerts.Evaluate(ctx, s, at); err != nil {
			t.Fatal(err)
		}
		o, e, err := alerts.List(ctx, s, admin, acme, func(string) bool { return true }, func(string) bool { return true }, at.Add(-24*time.Hour), 1000)
		if err != nil {
			t.Fatal(err)
		}
		rows := func(x []alerts.Alert) []row {
			var out []row
			for _, a := range x {
				out = append(out, row{a.Network, a.NetworkName, a.DeviceName, a.Kind, a.Subject, a.Detail})
			}
			slices.SortFunc(out, func(a, b row) int { return strings.Compare(a.kind+a.subject, b.kind+b.subject) })
			return out
		}
		return rows(o), rows(e)
	}

	// The office's link: the hop answered in the morning, the newest 3 checks lose 3 pings of 30: open; the lab's hop
	// never answers: none
	linkCheck(office, now.Add(-20*time.Hour), 10)
	for _, m := range []time.Duration{14, 9, 4} {
		linkCheck(office, now.Add(-m*time.Minute), 9)
		linkCheck(lab, now.Add(-m*time.Minute), 0)
	}
	open, _ := list(now)
	if !slices.Equal(open, []row{{office, "Office", "", alerts.Link, "loss", "10"}}) {
		t.Fatalf("losing: %+v", open)
	}
	// Checks without a loss: 2 of 30, then 1 of 30, stays (over 2 %); none of 30, it ends
	for i, m := range []time.Duration{1, 6, 11} {
		linkCheck(office, now.Add(m*time.Minute), 10)
		if open, _ := list(now.Add((m + 1) * time.Minute)); len(open) != map[bool]int{true: 1, false: 0}[i < 2] {
			t.Fatalf("%d clean: %+v", i+1, open)
		}
	}

	// The link down: two computers' outages that overlap one alert (25 minutes), another one; one judged later over
	// the first none; one judged before the company's alerts were first evaluated none
	outage := func(network string, began, back, judged time.Time, verdict string) {
		t.Helper()
		exec(`INSERT INTO network_outages (network_id, company_id, began, ended, back, fails, received_at, verdict, judged_at)
		      VALUES ($1, $2, $3, $4, $4, 3, $4, $5, $6)`, network, acme, began, back, verdict, judged)
	}
	at := now.Add(15 * time.Minute)
	outage(office, now.Add(-60*time.Minute), now.Add(-40*time.Minute), now.Add(-20*time.Minute), "down")
	outage(office, now.Add(-58*time.Minute), now.Add(-35*time.Minute), now.Add(-19*time.Minute), "down")
	outage(office, now.Add(-200*time.Minute), now.Add(-180*time.Minute), now.Add(-10*time.Minute), "down")
	outage(office, now.Add(-100*time.Minute), now.Add(-80*time.Minute), now.Add(-10*time.Minute), "server")
	outage(lab, now.Add(-300*time.Minute), now.Add(-280*time.Minute), now.Add(-3*time.Hour), "down")
	_, ended := list(at)
	downs := slices.DeleteFunc(ended, func(r row) bool { return r.kind != alerts.Link || !strings.HasPrefix(r.subject, "down:") })
	if !slices.Equal(downs, []row{
		{office, "Office", "", alerts.Link, "down:" + now.Add(-200*time.Minute).UTC().Format(time.RFC3339), "20"},
		{office, "Office", "", alerts.Link, "down:" + now.Add(-60*time.Minute).UTC().Format(time.RFC3339), "25"}}) {
		t.Fatalf("down: %+v", downs)
	}
	outage(office, now.Add(-50*time.Minute), now.Add(-30*time.Minute), at, "down")
	_, ended = list(at.Add(5 * time.Minute))
	if n := len(slices.DeleteFunc(ended, func(r row) bool { return !strings.HasPrefix(r.subject, "down:") })); n != 2 {
		t.Fatalf("judged later: %d", n)
	}
	// The lab's 12 outages (a hacked computer's): 10 a day
	for i := range 12 {
		began := now.Add(-time.Duration(20+i*30) * time.Hour / 24)
		outage(lab, began, began.Add(20*time.Minute), at.Add(5*time.Minute), "down")
	}
	_, ended = list(at.Add(6 * time.Minute))
	if n := len(slices.DeleteFunc(ended, func(r row) bool { return r.network != lab || !strings.HasPrefix(r.subject, "down:") })); n != 10 {
		t.Fatalf("a day's most: %d", n)
	}

	// New devices: the office's first discovery none; then one unknown (its name the one it gave), one known, a
	// computer's; the lab's first discovery none
	n := 10
	device := func(network, mac string, first time.Time, names string) {
		t.Helper()
		exec(`UPDATE networks SET discovered_at = $2 WHERE id = $1 AND discovered_at IS NULL`, network, first) // (as networks.Found)
		exec(`INSERT INTO network_devices (network_id, company_id, mac, ipv4, names, ports, first_seen, last_seen)
		      VALUES ($1, $2, $3, ARRAY[$4::inet], $5::jsonb, '{}', $6, $6)`, network, acme, mac, fmt.Sprintf("192.168.10.%d", n), names, first)
		n++
	}
	first, second := now.Add(-90*time.Minute), now.Add(16*time.Minute)
	device(office, "00:11:22:00:00:01", first, `[]`)
	device(office, "00:11:22:00:00:02", first, `[]`)
	device(office, "00:11:22:00:00:10", second, `[{"source": "netbios", "name": "NAS-01"}]`)
	device(office, "00:11:22:00:00:11", second, `[]`)
	exec(`UPDATE network_devices SET known_name = 'Printer' WHERE mac = '00:11:22:00:00:11'`)
	device(office, "00:11:22:00:00:12", second, `[]`)
	exec(`INSERT INTO computer_macs (computer_id, company_id, mac, last_seen) VALUES ($1, $2, '00:11:22:00:00:12', $3)`, pc, acme, now)
	device(lab, "00:11:22:00:00:20", second, `[]`)
	newOnes := func(at time.Time) []row {
		t.Helper()
		_, ended := list(at)
		return slices.DeleteFunc(ended, func(r row) bool { return r.kind != alerts.NewDevice })
	}
	got := newOnes(now.Add(17 * time.Minute))
	if len(got) != 1 || got[0].device != "NAS-01" || got[0].subject != "00:11:22:00:00:10" || !strings.HasPrefix(got[0].detail, "00:11:22:00:00:10\t192.168.10.12\t") {
		t.Fatalf("new: %+v", got)
	}
	// 25 at once: 20, then one of 5 more; none of them later; one found after, its own
	third := now.Add(18 * time.Minute)
	for i := range 25 {
		device(office, fmt.Sprintf("00:11:22:00:01:%02x", i), third, `[]`)
	}
	if got := newOnes(now.Add(19 * time.Minute)); len(got) != 22 || !slices.ContainsFunc(got, func(r row) bool {
		return r.subject == "more:"+third.UTC().Format(time.RFC3339Nano) && r.detail == "5"
	}) {
		t.Fatalf("a flood: %d %+v", len(got), got)
	}
	if got := newOnes(now.Add(25 * time.Minute)); len(got) != 22 {
		t.Fatalf("the rest later: %d", len(got))
	}
	device(office, "00:11:22:00:02:01", now.Add(26*time.Minute), `[]`)
	if got := newOnes(now.Add(27 * time.Minute)); len(got) != 23 {
		t.Fatalf("one after: %d", len(got))
	}
	// The office's devices all pruned (not seen for the period): one found then is new all the same
	exec(`DELETE FROM network_devices WHERE network_id = $1`, office)
	device(office, "00:11:22:00:03:01", now.Add(28*time.Minute), `[]`)
	if got := newOnes(now.Add(29 * time.Minute)); len(got) != 24 {
		t.Fatalf("after a prune: %d", len(got))
	}

	// Two checks within 20 minutes losing half: none (3 at least); a third: open; no checks for a day: it ends
	linkCheck(office, now.Add(40*time.Minute), 5)
	linkCheck(office, now.Add(45*time.Minute), 5)
	if open, _ := list(now.Add(46 * time.Minute)); len(open) != 0 {
		t.Fatalf("2 checks: %+v", open)
	}
	linkCheck(office, now.Add(50*time.Minute), 5)
	if open, _ := list(now.Add(51 * time.Minute)); len(open) != 1 || open[0].detail != "50" {
		t.Fatalf("3 checks: %+v", open)
	}
	if open, _ := list(now.Add(51*time.Minute + alerts.LossHop)); len(open) != 0 {
		t.Fatalf("no checks for a day: %+v", open)
	}
}
