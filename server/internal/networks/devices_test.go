package networks_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/store"
)

// A network's devices past networks.MaxKept: those seen longest ago go, the ones marked known last; an
// administrator's mark refused for a bad name or notes, a person's for their role.
func TestDevicesKept(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	f.note(t, f.pc1, map[string]any{"adapters": map[string]any{"00:16:3e:10:00:01": adapter("cable", "192.168.10.20/24", "192.168.10.1", office, "")}},
		nil, now)
	var network string
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `UPDATE networks SET site_id = $2 WHERE company_id = $1 RETURNING id::text`, f.acme, f.krakow).Scan(&network)
	}); err != nil {
		t.Fatal(err)
	}
	// MaxKept devices, seen a day ago and earlier (the oldest an hour apart); the two oldest marked known
	exec(`INSERT INTO network_devices (network_id, company_id, mac, ipv4, names, ports, first_seen, last_seen)
	      SELECT $1, $2, ('00:80:77:' || lpad(to_hex(i / 65536), 2, '0') || ':' || lpad(to_hex((i / 256) % 256), 2, '0') || ':' ||
	                      lpad(to_hex(i % 256), 2, '0'))::macaddr,
	             '{192.168.10.7}', '[]', '{}', $3::timestamptz - make_interval(hours => i), $3::timestamptz - make_interval(hours => i)
	      FROM generate_series(1, $4::int) i`, network, f.acme, now.Add(-24*time.Hour), networks.MaxKept)
	exec(`UPDATE network_devices SET known_name = 'Old' WHERE network_id = $1 AND last_seen <= $2`, network,
		now.Add(-24*time.Hour-time.Duration(networks.MaxKept-1)*time.Hour))
	found := func(macs ...string) {
		t.Helper()
		var d agentproto.Discovery
		for _, m := range macs {
			d.Devices = append(d.Devices, agentproto.Found{MAC: m, IPv4: []string{"192.168.10.8"}, Ports: []int{}, Names: []agentproto.FoundName{}})
		}
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error { return networks.Found(ctx, tx, f.acme, network, d, now) }); err != nil {
			t.Fatal(err)
		}
	}
	count := func(sql string, args ...any) int {
		t.Helper()
		var n int
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT count(*) FROM network_devices WHERE network_id = $1`, network); n != networks.MaxKept {
		t.Fatalf("made %d", n)
	}
	// Two new devices: the two oldest not known go
	found("00:16:3e:20:00:01", "00:16:3e:20:00:02")
	if n := count(`SELECT count(*) FROM network_devices WHERE network_id = $1`, network); n != networks.MaxKept {
		t.Fatalf("kept %d", n)
	}
	if n := count(`SELECT count(*) FROM network_devices WHERE network_id = $1 AND known_name IS NOT NULL`, network); n != 2 {
		t.Fatalf("known kept %d", n)
	}
	// The network's first discovery's time kept, once (a device found then isn't a new one, part 38d-2)
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return networks.Found(ctx, tx, f.acme, network, agentproto.Discovery{Devices: []agentproto.Found{}}, now.Add(time.Hour))
	}); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM networks WHERE id = $1 AND discovered_at = $2`, network, now); n != 1 {
		t.Fatalf("the first discovery's time: %d", n)
	}
	if n := count(`SELECT count(*) FROM network_devices WHERE network_id = $1 AND last_seen < $2 AND known_name IS NULL`, network,
		now.Add(-24*time.Hour-time.Duration(networks.MaxKept-3)*time.Hour)); n != 0 {
		t.Fatalf("the oldest unknown kept: %d", n)
	}

	// The page's list: by address, at most MaxShown, the rest counted
	d, err := networks.ListDevices(ctx, f.s, f.admin, f.acme, network, networks.FilterUnknown, nil, 30, now)
	if err != nil || len(d.List) != networks.MaxShown || d.More != networks.MaxKept-2-networks.MaxShown || d.Known != 2 ||
		d.Unknown != networks.MaxKept-2 || d.All != networks.MaxKept || len(d.Random) != 30 {
		t.Fatalf("listed %d, more %d, known %d, unknown %d, all %d: %v", len(d.List), d.More, d.Known, d.Unknown, d.All, err)
	}

	// Marks refused
	mac := "00:16:3e:20:00:01"
	for _, c := range []struct {
		who, mac, name, notes string
		want                  error
	}{{f.admin, mac, " Printer", "", networks.ErrDeviceName}, {f.admin, mac, strings.Repeat("x", 101), "", networks.ErrDeviceName},
		{f.admin, mac, "Printer", "a\x00b", networks.ErrNotes}, {f.admin, mac, "Printer", strings.Repeat("ż", 1001), networks.ErrNotes},
		{f.admin, mac, "Printer", "a\u202eb", networks.ErrNotes},
		{f.admin, "00:16:3e:20:00:09", "Printer", "", networks.ErrNoDevice}, {f.admin, "02:16:3e:20:00:01", "Printer", "", networks.ErrNoDevice},
		{f.person, mac, "Printer", "", networks.ErrNotAdmin}} {
		if err := networks.MarkDevice(ctx, f.s, c.who, f.acme, network, c.mac, c.name, c.notes, now); !errors.Is(err, c.want) {
			t.Errorf("%q %q %q: %v", c.mac, c.name, c.notes, err)
		}
	}
	// Notes of 1000 letters, lines and tabs kept; the mark taken off
	if err := networks.MarkDevice(ctx, f.s, f.admin, f.acme, network, strings.ToUpper(mac), "Printer",
		strings.Repeat("ż", 499)+"\r\n\t"+strings.Repeat("ż", 499)+"\r\n", now); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM network_devices WHERE mac = $1 AND known_name = 'Printer' AND known_by = $2 AND known_notes = $3`,
		mac, f.admin, strings.Repeat("ż", 499)+"\n\t"+strings.Repeat("ż", 499)); n != 1 {
		t.Fatal("not marked")
	}
	if err := networks.MarkDevice(ctx, f.s, f.admin, f.acme, network, mac, "", "", now); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM network_devices WHERE mac = $1 AND known_name IS NULL AND known_by IS NULL AND known_notes = ''`,
		mac); n != 1 {
		t.Fatal("still marked")
	}

	// A computer's adapter not given now (a dock's) is still the computer's; one two computers gave, the one's that
	// gave it last; never marked known
	dock := "00:16:3e:10:00:01"
	found(dock)
	computer := func() string {
		t.Helper()
		d, err := networks.ListDevices(ctx, f.s, f.admin, f.acme, network, networks.FilterComputers, nil, 90, now)
		if err != nil || len(d.List) != 1 || d.List[0].MAC != dock || d.List[0].Kind != networks.KindComputer {
			t.Fatalf("the computers: %+v %v", d.List, err)
		}
		return d.List[0].Computer
	}
	f.note(t, f.pc1, map[string]any{"adapters": map[string]any{"00:16:3e:10:00:09": adapter("wifi", "10.0.0.20/24", "10.0.0.1", home, "Home")}},
		nil, now.Add(time.Hour))
	if pc := computer(); pc != f.pc1 {
		t.Fatalf("the dock's: %s", pc)
	}
	f.note(t, f.pc2, map[string]any{"adapters": map[string]any{dock: adapter("cable", "192.168.10.21/24", "192.168.10.1", office, "")}},
		nil, now.Add(2*time.Hour))
	if pc := computer(); pc != f.pc2 {
		t.Fatalf("given last: %s", pc)
	}
	if err := networks.MarkDevice(ctx, f.s, f.admin, f.acme, network, dock, "Dock", "", now); !errors.Is(err, networks.ErrNoDevice) {
		t.Fatalf("a computer marked: %v", err)
	}
	// Its MAC addresses go 90 days after they were last given
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, _, macs, err := networks.Prune(ctx, tx, f.acme, now.Add(time.Hour+networks.Keep+time.Minute))
		if macs != 2 {
			t.Errorf("MAC addresses pruned: %d", macs)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM computer_macs WHERE company_id = $1`, f.acme); n != 1 {
		t.Fatalf("MAC addresses kept: %d", n)
	}
}
