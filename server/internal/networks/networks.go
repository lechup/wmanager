// Package networks keeps the company's networks (v1.4, docs/v1.4.md "The common base: the company's networks"): each
// IPv4 subnet behind a gateway's MAC address that the computers' inventories report, the computers seen in it, and
// the name and site an administrator gives it, which is the only way a network becomes the company's. A network
// without a site, likely somebody's home, is never proposed and goes once not seen for 90 days.
package networks

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// Keep is how long a network without a site, and a computer's sighting in any network, is kept once not seen
// (decided 2026-12-17).
const Keep = 90 * 24 * time.Hour

// MonitorKeep is how long a monitoring's work is kept (its checks are kept with the devices, retention's checks).
const MonitorKeep = 24 * time.Hour

// MaxNetworks is how many networks a company keeps at most: past it, a network new to the server isn't kept (what a
// computer reporting false adapters may cost the server).
const MaxNetworks = 5000

// MaxPerComputer is in how many networks a computer is kept as seen at most: past it, it isn't kept in another one
// (a laptop's offices, homes, hotels in 90 days), so a computer reporting false adapters doesn't fill the company's
// MaxNetworks alone.
const MaxPerComputer = 100

var (
	ErrNotMember = errors.New("not a member of the company")
	ErrNotAdmin  = errors.New("not an administrator of the company")
	ErrNotFound  = errors.New("no such network")
	ErrNoSite    = errors.New("no such site")
	ErrBadName   = errors.New("a network's name is at most 100 characters, without control characters")
)

// Network is one of the company's networks as the panel shows it.
type Network struct {
	ID         string
	Subnet     string // "192.168.10.0/24"
	GatewayMAC string // "aa:bb:cc:dd:ee:ff"
	Name       string // "" not named
	SiteID     string // "" none
	SiteName   string
	FirstSeen  time.Time
	LastSeen   time.Time
	// Computers is how many computers were seen in it, Wired how many of them on a cable, SSIDs its Wi-Fi's names
	Computers int
	Wired     int
	SSIDs     []string
	// Seen are the computers seen in it that the person may see (Of and All only), by name
	Seen []Seen
	// In are the computers whose last poll told they were in it that the person may see (Of only, for a network with a
	// site: only a signed network's are told, and one without a site is no signed network's), the newest first;
	// inHidden the last contacts of those the person may not see. InNow gives those polling now.
	In       []In
	inHidden []time.Time
	// Elsewhere are the networks of the same subnet behind another router, without a site, first seen after this one
	// was last seen, where computers of this one were seen too (two, or its only one): a router replaced (Of only, for
	// an administrator)
	Elsewhere []Network
	// Devices are its devices, by MAC address, and Random its days' counts of random addresses, oldest first (All only,
	// for the company's export; v1.4, part 16c-2: as kept, without the maker by prefix or the computers)
	Devices []Device
	Random  []Day
	// WatchedAll are its watched devices, by their addresses, with their last checks (All only; v1.4, part 38a-2: their
	// checks a page at a time, ExportChecks)
	WatchedAll []Watched
	// AddressesAll are the addresses it was seen from, oldest first (All only; v1.4, part 38c-2)
	AddressesAll []SeenFrom
	computers    []string
}

// Seen is a computer seen in a network.
type Seen struct {
	Computer  string
	Name      string
	Kind      string // agentproto.AdapterCable or AdapterWiFi
	SSID      string
	FirstSeen time.Time
	LastSeen  time.Time
}

// In is a computer whose last poll told it was in the network (v1.4, part 2e: a signed network's, by an agent of
// v1.4), through a cable or Wi-Fi only, on mains power or a battery, with its last contact (the poll's, give or take
// computers.ContactEvery).
type In struct {
	Computer    string
	Name        string
	Cable       bool
	Mains       bool
	LastContact time.Time
}

// InWithin is how recent a computer's last contact is for it to be in a network now: a computer polling has one at
// most a minute old (computers.ContactEvery) when its poll, waiting up to 50 seconds, starts; one older stopped polling
// (asleep, off, gone).
const InWithin = 3 * time.Minute

// InNow is the computers polling now whose last poll told they were in the network (a last contact within InWithin
// of now) that the person may see, and how many more there are that the person may not.
func (n Network) InNow(now time.Time) (in []In, hidden int) {
	recent := func(t time.Time) bool { return !t.Before(now.Add(-InWithin)) }
	for _, x := range n.In {
		if recent(x.LastContact) {
			in = append(in, x)
		}
	}
	for _, t := range n.inHidden {
		if recent(t) {
			hidden++
		}
	}
	return in, hidden
}

// Home says whether a network is listed last: without a site, seen by one computer only (most likely somebody's
// home).
func (n Network) Home() bool { return n.SiteID == "" && n.Computers <= 1 }

type sighting struct {
	subnet, gatewayMAC, kind, ssid string
}

// sightings are the networks a report's adapters are in: for each adapter with a gateway and its MAC address, the
// subnet of its address the gateway is in (a /8 to a /30, not link-local), once each, a cable's over a Wi-Fi's
func sightings(now map[string]any) []sighting {
	adapters, _ := now["adapters"].(map[string]any)
	byNetwork := map[[2]string]sighting{}
	for _, mac := range slices.Sorted(maps.Keys(adapters)) {
		if len(byNetwork) == agentproto.MaxAdapters {
			break
		}
		b, err := json.Marshal(adapters[mac])
		var a agentproto.Adapter
		if err != nil || json.Unmarshal(b, &a) != nil || !a.Valid() || a.Gateway == "" || a.GatewayMAC == "" {
			continue
		}
		gw := netip.MustParseAddr(a.Gateway)
		if gw.IsLinkLocalUnicast() || gw.IsLoopback() || gw.IsUnspecified() {
			continue
		}
		for _, s := range a.IPv4 {
			p := netip.MustParsePrefix(s)
			if p.Bits() < 8 || p.Bits() > 30 || !p.Masked().Contains(gw) {
				continue
			}
			k := [2]string{p.Masked().String(), a.GatewayMAC}
			if old, ok := byNetwork[k]; !ok || old.kind != agentproto.AdapterCable {
				byNetwork[k] = sighting{k[0], k[1], a.Kind, a.SSID}
			}
			break
		}
	}
	return slices.SortedFunc(maps.Values(byNetwork), func(x, y sighting) int {
		return cmp.Or(strings.Compare(x.subnet, y.subnet), strings.Compare(x.gatewayMAC, y.gatewayMAC))
	})
}

// Note keeps the networks a computer's newest report says it is in (its now.adapters), in the inventory's own
// transaction: each network's last sighting, and the computer's in it. A report whose adapters couldn't be read
// (errors.adapters) changes nothing; a computer seen in MaxPerComputer networks isn't kept in another one. Then its
// adapters' MAC addresses (computer_macs). Each network's row is locked before its sightings', those before the MAC
// addresses', as Prune does.
func Note(ctx context.Context, tx pgx.Tx, companyID, computerID string, now map[string]any, errs map[string]string, at time.Time) error {
	if _, failed := errs["adapters"]; failed {
		return nil
	}
	var in int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM network_computers WHERE computer_id = $1`, computerID).Scan(&in); err != nil {
		return err
	}
	for _, s := range sightings(now) {
		var id string
		var known bool
		if in >= MaxPerComputer {
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM network_computers c JOIN networks n ON n.id = c.network_id
			                            WHERE c.computer_id = $1 AND n.subnet = $2::cidr AND n.gateway_mac = $3::macaddr)`,
				computerID, s.subnet, s.gatewayMAC).Scan(&known); err != nil {
				return err
			}
			if !known {
				continue
			}
		}
		err := tx.QueryRow(ctx, `
			WITH found AS (
			    UPDATE networks SET last_seen = greatest(last_seen, $4)
			    WHERE company_id = $1 AND subnet = $2::cidr AND gateway_mac = $3::macaddr RETURNING id),
			made AS (
			    INSERT INTO networks (company_id, subnet, gateway_mac, first_seen, last_seen)
			    SELECT $1, $2::cidr, $3::macaddr, $4, $4
			    WHERE NOT EXISTS (SELECT 1 FROM found) AND (SELECT count(*) FROM networks WHERE company_id = $1) < $5
			    ON CONFLICT (company_id, subnet, gateway_mac) DO UPDATE SET last_seen = greatest(networks.last_seen, $4)
			    RETURNING id)
			SELECT id FROM found UNION ALL SELECT id FROM made`,
			companyID, s.subnet, s.gatewayMAC, at, MaxNetworks).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) { // the company's networks full
			continue
		}
		if err != nil {
			return err
		}
		var inserted bool
		if err := tx.QueryRow(ctx, `
			INSERT INTO network_computers (network_id, company_id, computer_id, kind, ssid, first_seen, last_seen)
			VALUES ($1, $2, $3, $4, $5, $6, $6)
			ON CONFLICT (network_id, computer_id) DO UPDATE SET kind = $4, ssid = $5,
			    last_seen = greatest(network_computers.last_seen, $6)
			RETURNING xmax = 0`,
			id, companyID, computerID, s.kind, s.ssid, at).Scan(&inserted); err != nil {
			return err
		}
		if inserted {
			in++
		}
	}
	// The adapters' MAC addresses: a device a discovery finds with one is the computer (v1.4, part 16c-2)
	return noteMACs(ctx, tx, companyID, computerID, now, at)
}

func role(ctx context.Context, tx pgx.Tx, accountID, companyID string, admin bool) error {
	r, err := chains.Role(ctx, tx, accountID, companyID)
	switch {
	case err != nil:
		return err
	case r == "":
		return ErrNotMember
	case admin && r != "admin":
		return ErrNotAdmin
	}
	return nil
}

// read is the company's networks with their computers (all of them: the caller filters by the person's rights)
func read(ctx context.Context, tx pgx.Tx, companyID, id string) ([]Network, error) {
	rows, err := tx.Query(ctx, `
		SELECT n.id, n.subnet::text, n.gateway_mac::text, n.name, coalesce(n.site_id::text, ''), coalesce(s.name, ''),
		       n.first_seen, n.last_seen,
		       coalesce(array_agg(c.computer_id ORDER BY c.computer_id) FILTER (WHERE c.computer_id IS NOT NULL), '{}'),
		       count(c.computer_id) FILTER (WHERE c.kind = 'cable'),
		       coalesce(array_agg(DISTINCT c.ssid) FILTER (WHERE c.ssid <> ''), '{}')
		FROM networks n LEFT JOIN sites s ON s.id = n.site_id LEFT JOIN network_computers c ON c.network_id = n.id
		WHERE n.company_id = $1 AND ($2 = '' OR n.id::text = $2)
		GROUP BY n.id, s.name`, companyID, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Network, error) {
		var n Network
		err := r.Scan(&n.ID, &n.Subnet, &n.GatewayMAC, &n.Name, &n.SiteID, &n.SiteName, &n.FirstSeen, &n.LastSeen,
			&n.computers, &n.Wired, &n.SSIDs)
		n.Computers = len(n.computers)
		return n, err
	})
}

// visible says which networks a person may see (may: a computer they have "data" over; nil for an administrator,
// who sees them all): a site's network when a computer of theirs has its record at that site, one without a site when
// a computer of theirs was seen in it (decided 2026-12-17)
func visible(ctx context.Context, tx pgx.Tx, companyID string, list []Network, may func(string) bool) ([]Network, error) {
	if may == nil {
		return list, nil
	}
	sites := map[string]bool{}
	rows, err := tx.Query(ctx, `SELECT site_id::text, computer_id FROM records WHERE company_id = $1 AND site_id IS NOT NULL AND computer_id IS NOT NULL`,
		companyID)
	if err != nil {
		return nil, err
	}
	var site, pc string
	if _, err := pgx.ForEachRow(rows, []any{&site, &pc}, func() error {
		if may(pc) {
			sites[site] = true
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(n Network) bool {
		if n.SiteID != "" {
			return !sites[n.SiteID]
		}
		return !slices.ContainsFunc(n.computers, may)
	}), nil
}

// List is the company's networks a person may see (may as for visible): those with a site first, by site and name,
// then the others by how many computers were seen in them, one seen by one computer only last, then the newest.
func List(ctx context.Context, s *store.Store, accountID, companyID string, may func(string) bool) ([]Network, error) {
	var out []Network
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		list, err := read(ctx, tx, companyID, "")
		if err != nil {
			return err
		}
		out, err = visible(ctx, tx, companyID, list, may)
		return err
	})
	slices.SortFunc(out, func(a, b Network) int {
		if c := compareBool(a.SiteID == "", b.SiteID == ""); c != 0 {
			return c
		}
		if a.SiteID != "" {
			return cmp.Or(strings.Compare(strings.ToLower(a.SiteName), strings.ToLower(b.SiteName)),
				strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
		}
		return cmp.Or(compareBool(a.Home(), b.Home()), cmp.Compare(b.Computers, a.Computers), b.LastSeen.Compare(a.LastSeen),
			strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
	})
	return out, err
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// Of is one network a person may see, with the computers seen in it that they may see and, for a network with a
// site, the networks of its subnet behind another router seen since where its computers were seen: ErrNotFound for
// one they may not.
func Of(ctx context.Context, s *store.Store, accountID, companyID, id string, may func(string) bool) (Network, error) {
	var n Network
	id = strings.ToLower(id)
	if !isUUID(id) {
		return n, ErrNotFound
	}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		list, err := read(ctx, tx, companyID, id)
		if err != nil {
			return err
		}
		if list, err = visible(ctx, tx, companyID, list, may); err != nil {
			return err
		}
		if len(list) == 0 {
			return ErrNotFound
		}
		n = list[0]
		rows, err := tx.Query(ctx, `
			SELECT c.computer_id, coalesce(pc.name, ''), c.kind, c.ssid, c.first_seen, c.last_seen
			FROM network_computers c LEFT JOIN computers pc ON pc.id = c.computer_id
			WHERE c.network_id = $1 ORDER BY lower(coalesce(pc.name, '')), c.computer_id`, n.ID)
		if err != nil {
			return err
		}
		seen, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Seen, error) {
			var x Seen
			return x, r.Scan(&x.Computer, &x.Name, &x.Kind, &x.SSID, &x.FirstSeen, &x.LastSeen)
		})
		if err != nil {
			return err
		}
		n.Seen = slices.DeleteFunc(seen, func(x Seen) bool { return may != nil && !may(x.Computer) })
		rows, err = tx.Query(ctx, `
			SELECT c.id, coalesce(c.name, ''), coalesce((x->>'cable')::boolean, false), coalesce(c.on_mains, false), c.last_contact
			FROM computers c CROSS JOIN LATERAL jsonb_array_elements(c.networks_now) x
			WHERE c.company_id = $1 AND x->>'id' = $2 AND c.last_contact IS NOT NULL
			ORDER BY c.last_contact DESC, lower(coalesce(c.name, '')), c.id`, companyID, n.ID)
		if err != nil {
			return err
		}
		in, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (In, error) {
			var x In
			return x, r.Scan(&x.Computer, &x.Name, &x.Cable, &x.Mains, &x.LastContact)
		})
		if err != nil {
			return err
		}
		for _, x := range in {
			switch {
			case n.SiteID == "": // no signed network's: a claim of an agent's own
			case may != nil && !may(x.Computer):
				n.inHidden = append(n.inHidden, x.LastContact)
			default:
				n.In = append(n.In, x)
			}
		}
		if n.SiteID == "" || may != nil { // the administrators', who give a network its site
			return nil
		}
		// A router replaced: nobody sees this network since the other appeared, and its computers are there (two of
		// them, or its only one). Not an employee's home on the same subnet, which this network is seen again after
		// (the next report of a computer of it), nor a network with a site.
		rows, err = tx.Query(ctx, `
			SELECT o.id, o.subnet::text, o.gateway_mac::text, o.name, o.first_seen, o.last_seen
			FROM networks o
			WHERE o.company_id = $1 AND o.subnet = $2::cidr AND o.gateway_mac <> $3::macaddr AND o.site_id IS NULL
			  AND o.first_seen > $4
			  AND (SELECT count(*) FROM network_computers oc JOIN network_computers nc ON nc.computer_id = oc.computer_id
			       WHERE oc.network_id = o.id AND nc.network_id = $5) >= $6
			ORDER BY o.last_seen DESC`, companyID, n.Subnet, n.GatewayMAC, n.LastSeen, n.ID, max(1, min(2, n.Computers)))
		if err != nil {
			return err
		}
		n.Elsewhere, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Network, error) {
			var o Network
			return o, r.Scan(&o.ID, &o.Subnet, &o.GatewayMAC, &o.Name, &o.FirstSeen, &o.LastSeen)
		})
		return err
	})
	return n, err
}

// All is every network of the company with the computers seen in each, by subnet and router: for its administrators
// (the company's export).
func All(ctx context.Context, s *store.Store, accountID, companyID string) ([]Network, error) {
	var out []Network
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var err error
		if out, err = read(ctx, tx, companyID, ""); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT c.network_id::text, c.computer_id, coalesce(pc.name, ''), c.kind, c.ssid, c.first_seen, c.last_seen
			FROM network_computers c LEFT JOIN computers pc ON pc.id = c.computer_id
			WHERE c.company_id = $1 ORDER BY lower(coalesce(pc.name, '')), c.computer_id`, companyID)
		if err != nil {
			return err
		}
		seen := map[string][]Seen{}
		var id string
		var x Seen
		if _, err := pgx.ForEachRow(rows, []any{&id, &x.Computer, &x.Name, &x.Kind, &x.SSID, &x.FirstSeen, &x.LastSeen}, func() error {
			seen[id] = append(seen[id], x)
			return nil
		}); err != nil {
			return err
		}
		for i := range out {
			out[i].Seen = seen[out[i].ID]
		}
		// The devices and the random addresses' counts (v1.4, part 16c-2)
		rows, err = tx.Query(ctx, `
			SELECT network_id::text, mac::text, ipv4::text[], names, ports, upnp_maker, upnp_model, first_seen, last_seen,
			       known_name IS NOT NULL, coalesce(known_name, ''), known_notes
			FROM network_devices WHERE company_id = $1 ORDER BY mac`, companyID)
		if err != nil {
			return err
		}
		devices := map[string][]Device{}
		var d Device
		var names []byte
		if _, err := pgx.ForEachRow(rows, []any{&id, &d.MAC, &d.IPv4, &names, &d.Ports, &d.Maker, &d.Model, &d.FirstSeen, &d.LastSeen,
			&d.Known, &d.KnownName, &d.KnownNote}, func() error {
			for i, a := range d.IPv4 {
				d.IPv4[i] = strings.TrimSuffix(a, "/32")
			}
			d.Names = nil
			if err := json.Unmarshal(names, &d.Names); err != nil {
				return err
			}
			devices[id] = append(devices[id], d)
			d = Device{}
			return nil
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT network_id::text, day, random FROM network_random WHERE company_id = $1 ORDER BY day`, companyID)
		if err != nil {
			return err
		}
		random := map[string][]Day{}
		var day Day
		if _, err := pgx.ForEachRow(rows, []any{&id, &day.Day, &day.Random}, func() error {
			random[id] = append(random[id], day)
			return nil
		}); err != nil {
			return err
		}
		for i := range out {
			out[i].Devices, out[i].Random = devices[out[i].ID], random[out[i].ID]
			if out[i].WatchedAll, err = watchedRows(ctx, tx, companyID, out[i].ID, "", func(string) bool { return false }); err != nil {
				return err
			}
			if out[i].AddressesAll, err = AddressesOf(ctx, tx, companyID, out[i].ID); err != nil {
				return err
			}
		}
		return nil
	})
	slices.SortFunc(out, func(a, b Network) int {
		return cmp.Or(strings.Compare(a.Subnet, b.Subnet), strings.Compare(a.GatewayMAC, b.GatewayMAC))
	})
	return out, err
}

// ValidName says whether a text is a network's name: "" (none), or a name as a signed state takes it
// (verify.CheckName: at most 100 characters, no control, formatting or invisible character, no space around).
func ValidName(name string) bool {
	return name == "" || verify.CheckName("name", name) == nil
}

// Set names a network and gives it a site ("" none), as one of the company's administrators asks; in the company's
// audit log as network.set.
func Set(ctx context.Context, s *store.Store, accountID, companyID, id, name, siteID string, now time.Time) error {
	name, id, siteID = strings.TrimSpace(name), strings.ToLower(id), strings.ToLower(siteID)
	if !ValidName(name) {
		return ErrBadName
	}
	if !isUUID(id) {
		return ErrNotFound
	}
	if siteID != "" && !isUUID(siteID) {
		return ErrNoSite
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var siteName string
		if siteID != "" {
			// Locked, so a site removed meanwhile waits for this one (records.RemoveSite)
			err := tx.QueryRow(ctx, `SELECT name FROM sites WHERE company_id = $1 AND id = $2 FOR SHARE`, companyID, siteID).Scan(&siteName)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNoSite
			}
			if err != nil {
				return err
			}
		}
		var subnet, mac string
		err := tx.QueryRow(ctx, `UPDATE networks SET name = $3, site_id = nullif($4, '')::uuid, set_at = $5, set_by = $6
		                         WHERE company_id = $1 AND id = $2 RETURNING subnet::text, gateway_mac::text`,
			companyID, id, name, siteID, now, accountID).Scan(&subnet, &mac)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "network.set",
			map[string]any{"network": id, "subnet": subnet, "gateway_mac": mac, "name": name, "site": siteID, "site_name": siteName})
		return err
	})
}

// Prune drops a company's networks without a site not seen for Keep, with their sightings, then its sightings of
// computers not seen in a network for Keep, and its computers' MAC addresses not given for Keep (retention.Keeper,
// each day): how many of each. A network's row first, then its sightings, then the MAC addresses, as Note locks them.
func Prune(ctx context.Context, tx pgx.Tx, companyID string, now time.Time) (nets, sightings, macs int64, err error) {
	cut := now.Add(-Keep)
	tag, err := tx.Exec(ctx, `DELETE FROM networks WHERE company_id = $1 AND site_id IS NULL AND last_seen < $2`, companyID, cut)
	if err != nil {
		return 0, 0, 0, err
	}
	nets = tag.RowsAffected()
	tag, err = tx.Exec(ctx, `DELETE FROM network_computers WHERE company_id = $1 AND last_seen < $2`, companyID, cut)
	if err != nil {
		return nets, 0, 0, err
	}
	sightings = tag.RowsAffected()
	tag, err = tx.Exec(ctx, `DELETE FROM computer_macs WHERE company_id = $1 AND last_seen < $2`, companyID, cut)
	return nets, sightings, tag.RowsAffected(), err
}

// Lock takes a network's lock for the transaction: its work is picked, handed and taken back one at a time
// (server/internal/work), and its watched devices change one at a time with what a discovery or a monitoring gives
// back. An advisory lock, not the network's row (which an inventory taken updates, and its sightings' rows reference).
func Lock(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('network_work:' || $1::text, 0))`, id)
	return err
}

// PruneWork drops a company's networks' work asked longer than Keep ago, a monitoring's MonitorKeep ago
// (retention.Keeper, once a day a company: a monitoring's kept a day or two), how many: work waits a day at most, so
// none is waiting by then.
func PruneWork(ctx context.Context, tx pgx.Tx, companyID string, now time.Time) (int64, error) {
	// A monitoring's after a day: one every few minutes, its checks kept with the devices
	tag, err := tx.Exec(ctx, `DELETE FROM network_work WHERE company_id = $1 AND (asked_at < $2 OR kind = 'monitor' AND asked_at < $3)`,
		companyID, now.Add(-Keep), now.Add(-MonitorKeep))
	return tag.RowsAffected(), err
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if r != '-' {
				return false
			}
		case !strings.ContainsRune("0123456789abcdefABCDEF", r):
			return false
		}
	}
	return true
}
