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
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/oui"
	"github.com/lechup/wmanager/server/internal/store"
)

// A network's devices (v1.4, part 16c-2; docs/v1.4.md "16 Network discovery"): what the discoveries found in a signed
// network, by MAC address; random addresses only counted, per day.

// The devices' limits.
const (
	// MaxKept is how many devices of a network are kept at most: past it, those seen longest ago go (a computer that
	// says it found thousands of devices each time doesn't fill the database), the ones marked known last
	MaxKept = 10000
	// MaxShown is how many devices the network's page lists at most (the rest counted)
	MaxShown = 1000
	// MaxNotes is how many characters an administrator's notes on a device have at most
	MaxNotes = 1000
	// RandomDays is how many days of random addresses' counts the page shows at most (the company's period of devices
	// fewer)
	RandomDays = 90
	// MaxMACs is how many of its adapters' MAC addresses a computer keeps at most (those given longest ago go)
	MaxMACs = 64
)

// The kinds a device is shown as, from its ports (a computer of the company's from the inventories).
const (
	KindComputer = "computer" // a computer of the company (its inventory has the MAC address), or one taking 3389
	KindPrinter  = "printer"  // 9100 or 631
	KindShare    = "share"    // 445: a computer or a NAS
	KindWeb      = "web"      // 80 or 443: a device with a web page
	KindSSH      = "ssh"      // 22
)

// The filters of the devices' list.
const (
	FilterComputers = "computers"
	FilterKnown     = "known"
	FilterUnknown   = "unknown"
)

// ErrNoDevice is a device the network doesn't have.
var ErrNoDevice = errors.New("networks: no such device in the network")

// ErrNotes is notes an administrator can't give a device: past MaxNotes, or with control characters.
var ErrNotes = errors.New("networks: notes of at most 1000 characters, without control characters")

// ErrDeviceName is a name an administrator can't give a device (as ValidName, and not empty).
var ErrDeviceName = errors.New("networks: a device's name has 1 to 100 characters, no control or invisible character")

// Device is a device of a network as the page shows it.
type Device struct {
	MAC   string
	IPv4  []string
	Names []agentproto.FoundName
	Ports []int
	// Maker is its UPnP description's ("" none), Model its model there; ByPrefix the maker of its MAC address's prefix
	// (the IEEE's lists; "" none)
	Maker, Model, ByPrefix string
	Kind                   string // one of the kinds, "" none known
	FirstSeen, LastSeen    time.Time
	// Computer is the company's computer with that MAC address ("" none) and its name
	Computer, ComputerName string
	// Known is an administrator's mark: the name and notes they gave it, who and when
	Known                bool
	KnownName, KnownNote string
	KnownBy              string // their name ("" an account since removed)
	KnownAt              time.Time
}

// Label is the name a device is shown by, to watch it: the one an administrator gave it, else the first name it gave,
// else its maker's and model, else its MAC address.
func (d Device) Label() string {
	switch {
	case d.KnownName != "":
		return d.KnownName
	case len(d.Names) > 0:
		return d.Names[0].Name
	case d.Maker != "" || d.Model != "":
		return strings.TrimSpace(d.Maker + " " + d.Model)
	}
	return d.MAC
}

// Day is how many different random addresses a day's discoveries saw.
type Day struct {
	Day    time.Time
	Random int
}

// Devices are a network's devices a person may see, by a filter, with the counts of each.
type Devices struct {
	List []Device
	// All, Computers, Known and Unknown count them by the filters, of those the person may see; Hidden counts the
	// company's computers outside their rights, not listed; More those past MaxShown, not listed
	All, Computers, Known, Unknown, Hidden, More int
	// Random is each day's count of the last days (0 a day without one; RandomDays at most, as ListDevices was asked),
	// oldest first; MaxRandom the most
	Random    []Day
	MaxRandom int
}

// Found keeps what a discovery found in a network, in the transaction that takes the work's result (the network's
// lock held): each device by its MAC address (its addresses, ports and the time seen; its names, maker and model when
// it gave any), and the day's count of random addresses (the most one discovery of the day saw). Past MaxKept, those
// seen longest ago go. The devices are written in their MAC addresses' order, as PruneDevices deletes them. The
// network's first discovery's time is kept (a device found then isn't a new one; v1.4, part 38d-2).
func Found(ctx context.Context, tx pgx.Tx, companyID, networkID string, d agentproto.Discovery, now time.Time) error {
	b := &pgx.Batch{}
	b.Queue(`UPDATE networks SET discovered_at = $3 WHERE company_id = $1 AND id = $2 AND discovered_at IS NULL`, companyID, networkID, now)
	for _, f := range slices.SortedFunc(slices.Values(d.Devices), func(a, b agentproto.Found) int { return strings.Compare(a.MAC, b.MAC) }) {
		names, err := json.Marshal(f.Names)
		if err != nil {
			return err
		}
		b.Queue(`INSERT INTO network_devices AS d (network_id, company_id, mac, ipv4, names, ports, upnp_maker, upnp_model, first_seen, last_seen)
		         VALUES ($1, $2, $3::macaddr, $4::inet[], $5::jsonb, $6, $7, $8, $9, $9)
		         ON CONFLICT (network_id, mac) DO UPDATE SET ipv4 = excluded.ipv4, ports = excluded.ports, last_seen = excluded.last_seen,
		           names = CASE WHEN jsonb_array_length(excluded.names) > 0 THEN excluded.names ELSE d.names END,
		           upnp_maker = CASE WHEN excluded.upnp_maker <> '' THEN excluded.upnp_maker ELSE d.upnp_maker END,
		           upnp_model = CASE WHEN excluded.upnp_model <> '' THEN excluded.upnp_model ELSE d.upnp_model END`,
			networkID, companyID, f.MAC, f.IPv4, string(names), f.Ports, f.Maker, f.Model, now)
	}
	b.Queue(`INSERT INTO network_random AS r (network_id, company_id, day, random) VALUES ($1, $2, $3::date, $4)
	         ON CONFLICT (network_id, day) DO UPDATE SET random = greatest(r.random, excluded.random)`,
		networkID, companyID, now.UTC().Format(time.DateOnly), d.Random)
	b.Queue(`DELETE FROM network_devices WHERE network_id = $1 AND mac IN (
	           SELECT mac FROM network_devices WHERE network_id = $1
	           ORDER BY known_name IS NOT NULL DESC, last_seen DESC, mac OFFSET $2)`, networkID, MaxKept)
	if err := tx.SendBatch(ctx, b).Close(); err != nil {
		return err
	}
	return follow(ctx, tx, networkID, d.Devices)
}

// follow moves the network's watched devices a discovery found only at other addresses (DHCP gave them others; part
// 38a-2), each to the first of them a device may have (agentproto.ValidWatched) that no other watched device keeps,
// all in one statement: two whose addresses DHCP swapped too (the addresses' uniqueness is checked at its end). One
// with no such address stays where it is, and so does one another would take its address from, until none conflicts.
func follow(ctx context.Context, tx pgx.Tx, networkID string, found []agentproto.Found) error {
	var subnet string
	if err := tx.QueryRow(ctx, `SELECT subnet::text FROM networks WHERE id = $1`, networkID).Scan(&subnet); err != nil {
		return err
	}
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, coalesce(mac::text, ''), host(address) FROM watched_devices WHERE network_id = $1`, networkID)
	if err != nil {
		return err
	}
	byMAC, at := map[string]string{}, map[string]string{}
	var id, mac, addr string
	if _, err := pgx.ForEachRow(rows, []any{&id, &mac, &addr}, func() error {
		at[id] = addr
		if mac != "" {
			byMAC[mac] = id
		}
		return nil
	}); err != nil {
		return err
	}
	elsewhere := map[string][]string{} // a device found, not at its address: where it was found
	for _, f := range found {
		if id, ok := byMAC[f.MAC]; ok && len(f.IPv4) > 0 && !slices.Contains(f.IPv4, at[id]) {
			elsewhere[id] = f.IPv4
		}
	}
	moving := slices.Sorted(maps.Keys(elsewhere))
	var to map[string]string
	for {
		used := map[string]bool{}
		for id, a := range at {
			if !slices.Contains(moving, id) {
				used[a] = true
			}
		}
		to = map[string]string{}
		for _, id := range moving {
			for _, a := range elsewhere[id] {
				if !used[a] && agentproto.ValidWatched([]agentproto.Watched{{ID: id, Address: a}}, p) {
					to[id], used[a] = a, true
					break
				}
			}
		}
		if len(to) == len(moving) {
			break
		}
		moving = slices.DeleteFunc(moving, func(id string) bool { _, ok := to[id]; return !ok })
	}
	if len(moving) == 0 {
		return nil
	}
	addrs := make([]string, len(moving))
	for i, id := range moving {
		addrs[i] = to[id]
	}
	_, err = tx.Exec(ctx, `UPDATE watched_devices w SET address = v.address FROM unnest($1::uuid[], $2::inet[]) v(id, address)
	                       WHERE w.id = v.id`, moving, addrs)
	return err
}

// ListDevices is a network's devices a person may see (may as for visible), by a filter ("" all, FilterComputers,
// FilterKnown, FilterUnknown), by their first address: a device with the MAC address of a company's computer whose
// inventory the person's rights don't reach is counted, not listed. With the random addresses' counts of the last
// days (1 to RandomDays: the company's period of devices keeps no more).
func ListDevices(ctx context.Context, s *store.Store, accountID, companyID, networkID, filter string, may func(string) bool,
	days int, now time.Time) (Devices, error) {
	var out Devices
	days = min(max(days, 1), RandomDays)
	networkID = strings.ToLower(networkID)
	if !isUUID(networkID) {
		return out, ErrNotFound
	}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		list, err := read(ctx, tx, companyID, networkID)
		if err != nil {
			return err
		}
		if list, err = visible(ctx, tx, companyID, list, may); err != nil {
			return err
		}
		if len(list) == 0 {
			return ErrNotFound
		}
		computers, err := computerMACs(ctx, tx, companyID)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT d.mac::text, d.ipv4::text[], d.names, d.ports, d.upnp_maker, d.upnp_model, d.first_seen, d.last_seen,
			       d.known_name IS NOT NULL, coalesce(d.known_name, ''), d.known_notes, coalesce(a.name, ''), d.known_at
			FROM network_devices d LEFT JOIN accounts a ON a.id = d.known_by
			WHERE d.network_id = $1 AND d.company_id = $2`, networkID, companyID)
		if err != nil {
			return err
		}
		all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Device, error) {
			var x Device
			var names []byte
			var knownAt *time.Time
			if err := r.Scan(&x.MAC, &x.IPv4, &names, &x.Ports, &x.Maker, &x.Model, &x.FirstSeen, &x.LastSeen,
				&x.Known, &x.KnownName, &x.KnownNote, &x.KnownBy, &knownAt); err != nil {
				return x, err
			}
			if knownAt != nil {
				x.KnownAt = *knownAt
			}
			for i, a := range x.IPv4 { // inet's text has no prefix length for a host's
				x.IPv4[i] = strings.TrimSuffix(a, "/32")
			}
			return x, json.Unmarshal(names, &x.Names)
		})
		if err != nil {
			return err
		}
		slices.SortFunc(all, func(a, b Device) int { return cmp.Or(compareAddrs(a.IPv4, b.IPv4), strings.Compare(a.MAC, b.MAC)) })
		for _, x := range all {
			x.ByPrefix = oui.Maker(x.MAC)
			x.Kind = kind(x.Ports)
			if pc, ok := computers[x.MAC]; ok {
				if may != nil && !may(pc[0]) {
					out.Hidden++
					continue
				}
				x.Computer, x.ComputerName, x.Kind = pc[0], pc[1], KindComputer
			}
			out.All++
			var in string
			switch {
			case x.Computer != "":
				out.Computers++
				in = FilterComputers
			case x.Known:
				out.Known++
				in = FilterKnown
			default:
				out.Unknown++
				in = FilterUnknown
			}
			if filter != "" && filter != in {
				continue
			}
			if len(out.List) == MaxShown {
				out.More++
				continue
			}
			out.List = append(out.List, x)
		}
		// The random addresses' counts of the last days
		first := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1-days)
		counts := map[string]int{}
		rows, err = tx.Query(ctx, `SELECT day::text, random FROM network_random WHERE network_id = $1 AND day >= $2::date`,
			networkID, first.Format(time.DateOnly))
		if err != nil {
			return err
		}
		var day string
		var n int
		if _, err := pgx.ForEachRow(rows, []any{&day, &n}, func() error {
			counts[day] = n
			return nil
		}); err != nil {
			return err
		}
		for i := range days {
			d := first.AddDate(0, 0, i)
			n := counts[d.Format(time.DateOnly)]
			out.Random = append(out.Random, Day{d, n})
			out.MaxRandom = max(out.MaxRandom, n)
		}
		return nil
	})
	return out, err
}

// computerMACs is the company's computers (their ids and names) by their adapters' MAC addresses: those their
// inventories give now, and those they gave in the last Keep days (computer_macs: an adapter not up now, a dock's);
// one two computers gave is the one's that gave it last.
func computerMACs(ctx context.Context, tx pgx.Tx, companyID string) (map[string][2]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT i.computer_id, coalesce(c.name, ''), k, i.reported_at
		FROM inventories i JOIN computers c ON c.id = i.computer_id
		CROSS JOIN LATERAL jsonb_object_keys(CASE WHEN jsonb_typeof(i.now->'adapters') = 'object' THEN i.now->'adapters'
		                                          ELSE '{}'::jsonb END) k
		WHERE i.company_id = $1
		UNION ALL
		SELECT m.computer_id, coalesce(c.name, ''), m.mac::text, m.last_seen
		FROM computer_macs m JOIN computers c ON c.id = m.computer_id
		WHERE m.company_id = $1`, companyID)
	if err != nil {
		return nil, err
	}
	out, last := map[string][2]string{}, map[string]time.Time{}
	var id, name, mac string
	var at time.Time
	_, err = pgx.ForEachRow(rows, []any{&id, &name, &mac, &at}, func() error {
		m, ok := agentproto.NormalMAC(mac)
		if !ok {
			return nil
		}
		if l, seen := last[m]; !seen || at.After(l) || at.Equal(l) && id < out[m][0] {
			out[m], last[m] = [2]string{id, name}, at
		}
		return nil
	})
	return out, err
}

// noteMACs keeps the MAC addresses of a computer's adapters its inventory gives now (not a random one), as given
// then (Note's); past MaxMACs, those given longest ago go.
func noteMACs(ctx context.Context, tx pgx.Tx, companyID, computerID string, now map[string]any, at time.Time) error {
	adapters, _ := now["adapters"].(map[string]any)
	var macs []string
	for k := range adapters {
		if m, ok := agentproto.NormalMAC(k); ok && !agentproto.RandomMAC(m) {
			macs = append(macs, m)
		}
	}
	slices.Sort(macs)
	if macs = slices.Compact(macs); len(macs) == 0 {
		return nil
	}
	if len(macs) > MaxMACs {
		macs = macs[:MaxMACs]
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO computer_macs (computer_id, company_id, mac, last_seen) SELECT $1, $2, m::macaddr, $4 FROM unnest($3::text[]) m
		ON CONFLICT (computer_id, mac) DO UPDATE SET last_seen = greatest(computer_macs.last_seen, excluded.last_seen)`,
		computerID, companyID, macs, at); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM computer_macs WHERE computer_id = $1 AND mac IN (
	                          SELECT mac FROM computer_macs WHERE computer_id = $1 ORDER BY last_seen DESC, mac OFFSET $2)`,
		computerID, MaxMACs)
	return err
}

// kind is what a device's ports say it is ("" nothing).
func kind(ports []int) string {
	has := func(p ...int) bool {
		return slices.ContainsFunc(p, func(x int) bool { return slices.Contains(ports, x) })
	}
	switch {
	case has(9100, 631):
		return KindPrinter
	case has(3389):
		return KindComputer
	case has(445):
		return KindShare
	case has(80, 443):
		return KindWeb
	case has(22):
		return KindSSH
	}
	return ""
}

// compareAddrs orders devices by their first IPv4 address (as numbers).
func compareAddrs(a, b []string) int {
	first := func(l []string) netip.Addr {
		if len(l) == 0 {
			return netip.Addr{}
		}
		x, _ := netip.ParseAddr(l[0])
		return x
	}
	return first(a).Compare(first(b))
}

// ValidNotes says whether a text is notes an administrator may give a device: at most MaxNotes characters of UTF-8,
// lines but no other control character.
func ValidNotes(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= MaxNotes && !strings.ContainsFunc(s, func(r rune) bool {
		return r != '\n' && r != '\r' && r != '\t' && unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}

// MarkDevice marks a network's device known, for one of the company's administrators, with the name and notes they
// give it (name "": the mark taken off); in the company's audit log as network.device.
func MarkDevice(ctx context.Context, s *store.Store, accountID, companyID, networkID, mac, name, notes string, now time.Time) error {
	networkID = strings.ToLower(networkID)
	m, ok := agentproto.NormalMAC(mac)
	if !isUUID(networkID) || !ok {
		return ErrNoDevice
	}
	notes = strings.TrimSpace(strings.ReplaceAll(notes, "\r\n", "\n"))
	if name != "" && !ValidName(name) {
		return ErrDeviceName
	}
	if name == "" {
		notes = ""
	}
	if !ValidNotes(notes) {
		return ErrNotes
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		// Not a company's computer (it is shown as the computer), and in a network with a site (the page shows none else)
		computers, err := computerMACs(ctx, tx, companyID)
		if err != nil {
			return err
		}
		if _, ok := computers[m]; ok {
			return ErrNoDevice
		}
		tag, err := tx.Exec(ctx, `
			UPDATE network_devices SET known_name = nullif($4, ''), known_notes = $5,
			  known_by = CASE WHEN $4 = '' THEN NULL ELSE $6::uuid END, known_at = CASE WHEN $4 = '' THEN NULL ELSE $7::timestamptz END
			WHERE company_id = $1 AND network_id = $2 AND mac = $3::macaddr
			  AND EXISTS (SELECT 1 FROM networks n WHERE n.id = $2 AND n.company_id = $1 AND n.site_id IS NOT NULL)`,
			companyID, networkID, m, name, notes, accountID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoDevice
		}
		detail := map[string]any{"network": networkID, "mac": m, "known": name != ""}
		if name != "" {
			detail["name"], detail["notes"] = name, notes
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "network.device", detail)
		return err
	})
}

// PruneDevices deletes a company's devices last seen before the cut, and its random addresses' counts of the days
// before it (retention.Keeper, by the company's period of devices).
func PruneDevices(ctx context.Context, tx pgx.Tx, companyID string, cut time.Time) (devices, days int64, err error) {
	// Locked in their networks' and MAC addresses' order, as Found writes them
	tag, err := tx.Exec(ctx, `DELETE FROM network_devices WHERE (network_id, mac) IN (
	                            SELECT network_id, mac FROM network_devices WHERE company_id = $1 AND last_seen < $2
	                            ORDER BY network_id, mac FOR UPDATE)`, companyID, cut)
	if err != nil {
		return 0, 0, err
	}
	devices = tag.RowsAffected()
	tag, err = tx.Exec(ctx, `DELETE FROM network_random WHERE company_id = $1 AND day < $2::date`, companyID,
		cut.UTC().Format(time.DateOnly))
	if err != nil {
		return devices, 0, err
	}
	return devices, tag.RowsAffected(), nil
}
