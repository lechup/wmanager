package networks_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

type fixture struct {
	s                   *store.Store
	acme, admin, person string
	pc1, pc2            string
	krakow              string
}

func setup(t *testing.T) fixture {
	t.Helper()
	ctx := context.Background()
	f := fixture{s: storetest.New(t), pc1: strings.Repeat("a", 64), pc2: strings.Repeat("b", 64)}
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &f.acme},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &f.admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &f.person}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		for _, m := range [][3]string{{f.admin, f.acme, "admin"}, {f.person, f.acme, "person"}} {
			if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, $3)`, m[0], m[1], m[2]); err != nil {
				return err
			}
		}
		for i, pc := range []string{f.pc1, f.pc2} {
			if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', $3)`,
				pc, f.acme, []string{"OFFICE-01", "LAPTOP-02"}[i]); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, `INSERT INTO sites (company_id, name) VALUES ($1, 'Kraków') RETURNING id`, f.acme).Scan(&f.krakow)
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fixture) note(t *testing.T, pc string, now map[string]any, errs map[string]string, at time.Time) {
	t.Helper()
	if err := f.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		return networks.Note(context.Background(), tx, f.acme, pc, now, errs, at)
	}); err != nil {
		t.Fatal(err)
	}
}

func adapter(kind, addr, gw, gwMAC, ssid string) map[string]any {
	a := map[string]any{"kind": kind, "ipv4": []any{addr}, "gateway": gw, "gateway_mac": gwMAC}
	if ssid != "" {
		a["ssid"] = ssid
	}
	return a
}

const (
	office   = "00:16:3e:77:00:01"
	home     = "00:16:3e:77:00:02"
	newer    = "00:16:3e:77:00:03"
	homeSame = "00:16:3e:77:00:04"
)

// The networks the computers' adapters are in, who sees them, an administrator naming one and giving it a site, a
// router replaced, and what goes after 90 days.
func TestNetworks(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	day := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	f.note(t, f.pc1, map[string]any{"adapters": map[string]any{
		"00:16:3e:77:01:01": adapter("wifi", "192.168.10.21/24", "192.168.10.1", office, "Biuro"),
		"00:16:3e:77:01:02": adapter("cable", "192.168.10.20/24", "192.168.10.1", office, ""), // the same network: a cable
		"00:16:3e:77:01:03": adapter("cable", "169.254.3.4/16", "169.254.0.1", home, ""),      // link-local
		"00:16:3e:77:01:04": adapter("cable", "10.9.0.5/24", "10.9.0.1", "", ""),              // no gateway's MAC
		"00:16:3e:77:01:05": map[string]any{"kind": "vpn", "ipv4": []any{"10.8.0.2/24"}, "gateway": "10.8.0.1", "gateway_mac": home},
	}}, nil, day)
	f.note(t, f.pc2, map[string]any{"adapters": map[string]any{
		"00:16:3e:77:02:01": adapter("wifi", "192.168.10.30/24", "192.168.10.1", office, "Biuro"),
	}}, nil, day)
	f.note(t, f.pc2, map[string]any{"adapters": map[string]any{
		"00:16:3e:77:02:01": adapter("wifi", "192.168.1.30/24", "192.168.1.1", home, "Dom"),
	}}, nil, day.Add(10*time.Hour))
	f.note(t, f.pc1, map[string]any{}, map[string]string{"adapters": "not read"}, day.Add(11*time.Hour)) // changes nothing

	list, err := networks.List(ctx, f.s, f.admin, f.acme, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Subnet != "192.168.10.0/24" || list[0].GatewayMAC != office || list[0].Computers != 2 ||
		list[0].Wired != 1 || strings.Join(list[0].SSIDs, ",") != "Biuro" || list[0].Home() ||
		list[1].Subnet != "192.168.1.0/24" || !list[1].Home() || !list[1].LastSeen.Equal(day.Add(10*time.Hour)) {
		t.Fatalf("the networks: %+v", list)
	}
	officeID, homeID := list[0].ID, list[1].ID

	// Only an administrator names one and gives it a site
	if err := networks.Set(ctx, f.s, f.person, f.acme, officeID, "Office", f.krakow, day); !errors.Is(err, networks.ErrNotAdmin) {
		t.Fatalf("a person names a network: %v", err)
	}
	for name, site := range map[string]string{"Off\nice": f.krakow, strings.Repeat("x", 101): f.krakow, "Office": "00000000-0000-0000-0000-000000000000"} {
		if err := networks.Set(ctx, f.s, f.admin, f.acme, officeID, name, site, day); err == nil {
			t.Errorf("%q at %s: taken", name, site)
		}
	}
	if err := networks.Set(ctx, f.s, f.admin, f.acme, officeID, " Kraków, office ", f.krakow, day); err != nil {
		t.Fatal(err)
	}
	if n, _ := networks.Of(ctx, f.s, f.admin, f.acme, officeID, nil); n.Name != "Kraków, office" || n.SiteName != "Kraków" || len(n.Seen) != 2 ||
		n.Seen[0].Name != "LAPTOP-02" || n.Seen[1].Kind != "cable" {
		t.Fatalf("the network named: %+v", n)
	}
	if err := records.RemoveSite(ctx, f.s, f.admin, f.acme, f.krakow); !errors.Is(err, records.ErrInUse) {
		t.Fatalf("a site a network has, removed: %v", err)
	}

	// A person with "data" over LAPTOP-02 only: the site's network once LAPTOP-02's record is at its site, with
	// LAPTOP-02 alone; the home network LAPTOP-02 was seen in; not OFFICE-01's
	may := func(pc string) bool { return pc == f.pc2 }
	if list, _ := networks.List(ctx, f.s, f.person, f.acme, may); len(list) != 1 || list[0].ID != homeID {
		t.Fatalf("the person's networks, no record: %+v", list)
	}
	if _, err := records.Save(ctx, f.s, f.admin, f.acme, records.Record{ComputerID: f.pc2, SiteID: f.krakow}, day); err != nil {
		t.Fatal(err)
	}
	if list, _ := networks.List(ctx, f.s, f.person, f.acme, may); len(list) != 2 || list[0].ID != officeID {
		t.Fatalf("the person's networks: %+v", list)
	}
	if n, err := networks.Of(ctx, f.s, f.person, f.acme, officeID, may); err != nil || len(n.Seen) != 1 || n.Seen[0].Computer != f.pc2 || n.Computers != 2 {
		t.Fatalf("the person's office: %+v %v", n, err)
	}
	if _, err := networks.Of(ctx, f.s, f.person, f.acme, homeID, func(string) bool { return false }); !errors.Is(err, networks.ErrNotFound) {
		t.Fatalf("a network of nobody's computer: %v", err)
	}

	// An employee's home on the office's subnet, behind its own router: not a router replaced, the office seen again
	f.note(t, f.pc2, map[string]any{"adapters": map[string]any{
		"00:16:3e:77:02:01": adapter("wifi", "192.168.10.30/24", "192.168.10.1", homeSame, "Dom"),
	}}, nil, day.Add(20*time.Hour))
	if n, _ := networks.Of(ctx, f.s, f.admin, f.acme, officeID, nil); len(n.Elsewhere) != 0 {
		t.Fatalf("the evening: %+v", n.Elsewhere) // one of the office's two computers there
	}
	f.note(t, f.pc1, map[string]any{"adapters": map[string]any{
		"00:16:3e:77:01:02": adapter("cable", "192.168.10.20/24", "192.168.10.1", office, ""),
	}}, nil, day.Add(24*time.Hour))
	if n, _ := networks.Of(ctx, f.s, f.admin, f.acme, officeID, nil); len(n.Elsewhere) != 0 {
		t.Fatalf("a home on the office's subnet: %+v", n.Elsewhere)
	}

	// The office's router replaced: its subnet behind a new one, where its computers now are; one of them isn't enough
	f.note(t, f.pc1, map[string]any{"adapters": map[string]any{
		"00:16:3e:77:01:02": adapter("cable", "192.168.10.20/24", "192.168.10.1", newer, ""),
	}}, nil, day.Add(30*24*time.Hour))
	if n, _ := networks.Of(ctx, f.s, f.admin, f.acme, officeID, nil); len(n.Elsewhere) != 0 {
		t.Fatalf("one of two computers: %+v", n.Elsewhere)
	}
	f.note(t, f.pc2, map[string]any{"adapters": map[string]any{
		"00:16:3e:77:02:01": adapter("wifi", "192.168.10.30/24", "192.168.10.1", newer, "Biuro"),
	}}, nil, day.Add(30*24*time.Hour+time.Hour))
	if n, _ := networks.Of(ctx, f.s, f.admin, f.acme, officeID, nil); len(n.Elsewhere) != 1 || n.Elsewhere[0].GatewayMAC != newer {
		t.Fatalf("the router replaced: %+v", n.Elsewhere)
	}
	if n, _ := networks.Of(ctx, f.s, f.person, f.acme, officeID, may); n.Elsewhere != nil {
		t.Fatalf("a person told of a router replaced: %+v", n.Elsewhere)
	}

	// 90 days on: the homes go, the site's network stays; the sightings not seen since go
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		nets, sightings, _, err := networks.Prune(ctx, tx, f.acme, day.Add(30*24*time.Hour+networks.Keep-time.Minute))
		if nets != 2 || sightings != 2 {
			t.Errorf("pruned: %d networks, %d sightings", nets, sightings)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	list, _ = networks.List(ctx, f.s, f.admin, f.acme, nil)
	var subnets []string
	for _, n := range list {
		subnets = append(subnets, n.Subnet+" "+n.GatewayMAC)
	}
	if strings.Join(subnets, ";") != "192.168.10.0/24 "+office+";192.168.10.0/24 "+newer || list[0].Computers != 0 || list[1].Computers != 2 {
		t.Fatalf("after 90 days: %v %+v", subnets, list)
	}
}

// A computer reporting false adapters: kept in MaxPerComputer networks at most, still seen again in those.
func TestNetworksPerComputer(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	at := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	for i := range networks.MaxPerComputer/16 + 1 {
		adapters := map[string]any{}
		for j := range 16 {
			n := i*16 + j
			adapters[fmt.Sprintf("00:16:3e:77:%02x:%02x", n/256, n%256)] = adapter("cable", fmt.Sprintf("10.%d.%d.2/24", n/256, n%256),
				fmt.Sprintf("10.%d.%d.1", n/256, n%256), "00:16:3e:77:00:01", "")
		}
		f.note(t, f.pc1, map[string]any{"adapters": adapters}, nil, at.Add(time.Duration(i)*time.Hour))
	}
	f.note(t, f.pc1, map[string]any{"adapters": map[string]any{
		"00:16:3e:77:00:00": adapter("cable", "10.0.0.2/24", "10.0.0.1", "00:16:3e:77:00:01", ""),
	}}, nil, at.Add(24*time.Hour))
	list, err := networks.List(ctx, f.s, f.admin, f.acme, nil)
	if err != nil || len(list) != networks.MaxPerComputer {
		t.Fatalf("%d networks: %v", len(list), err)
	}
	for _, n := range list {
		if n.Subnet == "10.0.0.0/24" && !n.LastSeen.Equal(at.Add(24*time.Hour)) {
			t.Errorf("a network it is kept in, seen again: %v", n.LastSeen)
		}
	}
}
