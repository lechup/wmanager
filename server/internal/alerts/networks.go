package alerts

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/oui"
)

// nkey is a network's alert: its network, kind and subject (a watched device's id, and a supply's place; the link's
// loss; an outage's start; a new device's MAC address).
type nkey struct{ network, kind, subject string }

// ncond is what a network's alert starts with: its network's and device's names, and its detail.
type ncond struct{ networkName, deviceName, detail string }

// supplyRead is a printer's supply as the newest SNMP read has it (agentproto.Supply).
type supplyRead struct {
	Name  string `json:"name"`
	Level int    `json:"level"`
	Max   int    `json:"max"`
}

// nstate is what the company's networks' alerts are evaluated from: the conditions there now (want), those known
// gone (gone: true; false there but not known), the watched devices' networks by id, those with an SNMP secret
// (snmpOn) and with a read of supplies (read), the networks with link checks within LossHop (checked).
type nstate struct {
	want    map[nkey]ncond
	gone    map[nkey]bool
	watched map[string]string
	read    map[string]bool
	snmpOn  map[string]bool
	checked map[string]bool
}

// networkName is a network's name as its alerts keep it: the one an administrator gave it, else its subnet.
const networkName = `CASE WHEN n.name <> '' THEN n.name ELSE n.subnet::text END`

// networkAlerts evaluates the company's alerts about its networks and their devices (v1.4, part 38d), as
// EvaluateCompany does its computers': one opens for each condition without one open; an open one ends when its
// condition is known gone, its device is no longer watched (or its network removed, or its SNMP secret taken away, for
// a supply), or its kind is turned off; one whose state isn't known now (no new check, no read, a level the printer
// doesn't tell) stays. A link down and a new device are alerts that end as they start, of what the server found since
// from (each once). With all their kinds off, the open ones only end.
func networkAlerts(ctx context.Context, tx pgx.Tx, set Settings, companyID string, from, now time.Time) error {
	st := nstate{want: map[nkey]ncond{}, gone: map[nkey]bool{}, watched: map[string]string{}, read: map[string]bool{},
		snmpOn: map[string]bool{}, checked: map[string]bool{}}
	if set.On(Device) || set.On(Supply) {
		if err := st.devices(ctx, tx, companyID, now); err != nil {
			return err
		}
	}
	if set.On(Link) {
		if err := st.loss(ctx, tx, companyID, now); err != nil {
			return err
		}
	}
	if err := st.settle(ctx, tx, set, companyID, now); err != nil {
		return err
	}
	if set.On(Link) {
		if err := linkDowns(ctx, tx, companyID, from, now); err != nil {
			return err
		}
	}
	if set.On(NewDevice) {
		return newDevices(ctx, tx, companyID, from, now)
	}
	return nil
}

// devices reads the watched devices' conditions. A device is down for DeviceDown when its checks since it was last
// up, each within DeviceDown of the one before (watched all along: an office's computers off for the night, then on,
// don't make the night a time down), span DeviceDown up to the newest, itself not older than DeviceDown; read from the
// checks of the last 2 DeviceDown only (the same: checks within DeviceDown of each other back past the newest's
// DeviceDown have one within 2 of them). A supply is low below SupplyBelow % of its most, in a read at most
// SupplyFresh old.
func (st nstate) devices(ctx context.Context, tx pgx.Tx, companyID string, now time.Time) error {
	rows, err := tx.Query(ctx, `
		SELECT w.id::text, w.network_id::text, `+networkName+`, w.name, c.up, c.at,
		       (SELECT max(g.at) FROM (SELECT d.at, d.at - lag(d.at) OVER (ORDER BY d.at) AS gap FROM device_checks d
		                               WHERE d.device_id = w.id AND d.at >= c.at - 2 * $2::interval
		                                 AND d.at > coalesce((SELECT max(u.at) FROM device_checks u
		                                                      WHERE u.device_id = w.id AND u.up AND u.at >= c.at - 2 * $2::interval),
		                                                     '-infinity')) g
		        WHERE g.gap IS NULL OR g.gap > $2),
		       CASE WHEN w.snmp IS NOT NULL AND jsonb_typeof(w.snmp_read->'supplies') = 'array' THEN w.snmp_read->'supplies' END,
		       w.snmp_read_at, w.snmp IS NOT NULL
		FROM watched_devices w JOIN networks n ON n.id = w.network_id
		LEFT JOIN LATERAL (SELECT d.up, d.at FROM device_checks d WHERE d.device_id = w.id ORDER BY d.at DESC LIMIT 1) c ON true
		WHERE w.company_id = $1`, companyID, DeviceDown)
	if err != nil {
		return err
	}
	var id, network, netName, name string
	var up *bool
	var newest, downSince *time.Time
	var supplies []byte
	var readAt *time.Time
	var snmp bool
	_, err = pgx.ForEachRow(rows, []any{&id, &network, &netName, &name, &up, &newest, &downSince, &supplies, &readAt, &snmp}, func() error {
		st.watched[id] = network
		st.snmpOn[id] = snmp
		// Down: its newest check found it down, DeviceDown after the first of its checks watched all along
		k := nkey{network, Device, id}
		switch {
		case up == nil: // never checked: not known
		case *up:
			st.gone[k] = true
		case downSince != nil && newest.Sub(*downSince) >= DeviceDown && now.Sub(*newest) <= DeviceDown:
			st.want[k] = ncond{netName, name, ""}
		}
		// A supply below SupplyBelow % of its most (one whose level or most the printer doesn't tell: not known), by its
		// place and name in the read
		if !snmp {
			return nil
		}
		var list []supplyRead
		if supplies == nil || json.Unmarshal(supplies, &list) != nil {
			return nil
		}
		st.read[id] = true
		for i, s := range list {
			k := nkey{network, Supply, id + ":" + strconv.Itoa(i) + ":" + s.Name}
			switch {
			case s.Max <= 0 || s.Level < 0, s.Level*100 < SupplyBelow*s.Max && (readAt == nil || now.Sub(*readAt) > SupplyFresh):
				st.gone[k] = false // there, not known (or known too long ago to open one)
			case s.Level*100 < SupplyBelow*s.Max:
				st.want[k] = ncond{netName, name, s.Name + "\t" + strconv.Itoa(s.Level*100/s.Max)}
			default:
				st.gone[k] = true
			}
		}
		return nil
	})
	return err
}

// loss reads each network's link losing pings past its router, from its checks of the last LossHop: losing, its
// newest LossChecks checks within LossWindow losing over LossOver % of their pings together, LossLost at least, while
// the hop answered any within LossHop; known gone, they lose LossUnder % or less together (one or more), or the hop
// answered none within LossHop (one that never answers pings). A network without checks within LossHop isn't
// checked: settle ends its alert.
func (st nstate) loss(ctx context.Context, tx pgx.Tx, companyID string, now time.Time) error {
	rows, err := tx.Query(ctx, `
		SELECT l.network_id::text, `+networkName+`, l.at, l.sent, l.answered
		FROM link_checks l JOIN networks n ON n.id = l.network_id
		WHERE l.company_id = $1 AND l.at > $2 ORDER BY l.network_id, l.at DESC`, companyID, now.Add(-LossHop))
	if err != nil {
		return err
	}
	type tally struct {
		name           string
		answers        int // checks answered within LossHop
		checks         int // the newest within LossWindow, LossChecks at most
		sent, answered int // of those
	}
	nets := map[string]*tally{}
	var network, name string
	var at time.Time
	var sent, answered int
	if _, err := pgx.ForEachRow(rows, []any{&network, &name, &at, &sent, &answered}, func() error {
		t := nets[network]
		if t == nil {
			t = &tally{name: name}
			nets[network] = t
		}
		if answered > 0 {
			t.answers++
		}
		if now.Sub(at) < LossWindow && t.checks < LossChecks {
			t.checks++
			t.sent += sent
			t.answered += answered
		}
		return nil
	}); err != nil {
		return err
	}
	for network, t := range nets {
		st.checked[network] = true
		k := nkey{network, Link, "loss"}
		lost := t.sent - t.answered
		switch {
		case t.answers == 0, t.checks > 0 && lost*100 <= LossUnder*t.sent:
			st.gone[k] = true
		case t.checks >= LossChecks && lost*100 > LossOver*t.sent && lost >= LossLost:
			st.want[k] = ncond{t.name, "", strconv.Itoa(lost * 100 / t.sent)}
		}
	}
	return nil
}

// settle ends the company's open alerts of its networks whose condition is known gone, whose device isn't watched,
// whose supply is gone from the read or whose device's SNMP secret was taken away, whose network was removed, or
// whose kind is off, then starts those wanted not open.
func (st nstate) settle(ctx context.Context, tx pgx.Tx, set Settings, companyID string, now time.Time) error {
	for k := range st.want {
		if !set.On(k.kind) {
			delete(st.want, k)
		}
	}

	// The open ones: those whose condition is known gone end, those not known stay
	var ends []int64
	open := map[nkey]bool{}
	rows, err := tx.Query(ctx, `SELECT id, coalesce(network_id::text, ''), kind, subject FROM alerts
	                            WHERE company_id = $1 AND ended_at IS NULL AND kind = ANY($2)`, companyID, NetworkKinds)
	if err != nil {
		return err
	}
	var aid int64
	var k nkey
	if _, err := pgx.ForEachRow(rows, []any{&aid, &k.network, &k.kind, &k.subject}, func() error {
		device, _, _ := strings.Cut(k.subject, ":")
		_, wanted := st.want[k]
		known, there := st.gone[k]
		end := false
		switch {
		case wanted:
		case !set.On(k.kind) || k.network == "" || known: // its network removed: ""
			end = true
		case k.kind == Device || k.kind == Supply:
			end = st.watched[device] != k.network ||
				k.kind == Supply && (!st.snmpOn[device] || st.read[device] && !there) // its secret taken away, gone from the read
		case k.kind == Link && k.subject == "loss":
			end = !st.checked[k.network] // no checks within LossHop
		}
		if end {
			ends = append(ends, aid)
		} else {
			open[k] = true
		}
		return nil
	}); err != nil {
		return err
	}
	if len(ends) > 0 {
		if _, err := tx.Exec(ctx, `
			WITH e AS (UPDATE alerts SET ended_at = $2 WHERE company_id = $1 AND id = ANY($3) AND ended_at IS NULL RETURNING id)
			INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, true, $2 FROM e ORDER BY id`,
			companyID, now, ends); err != nil {
			return err
		}
	}

	// The new ones start, in a steady order
	for _, k := range slices.SortedFunc(maps.Keys(st.want), func(a, b nkey) int {
		return cmp.Or(strings.Compare(a.network, b.network), slices.Index(Kinds, a.kind)-slices.Index(Kinds, b.kind),
			strings.Compare(a.subject, b.subject))
	}) {
		if open[k] {
			continue
		}
		c := st.want[k]
		if _, err := tx.Exec(ctx, `
			WITH a AS (INSERT INTO alerts (company_id, computer_name, network_id, network_name, device_name, kind, subject, detail, started_at)
			           VALUES ($1, '', $2, $3, $4, $5, $6, $7, $8)
			           ON CONFLICT (company_id, network_id, kind, subject) WHERE ended_at IS NULL AND network_id IS NOT NULL DO NOTHING
			           RETURNING id)
			INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, $8 FROM a`,
			companyID, k.network, c.networkName, c.deviceName, k.kind, k.subject, c.detail, now); err != nil {
			return err
		}
	}
	return nil
}

// point adds an alert of a network that ends as it starts, and its event.
func point(ctx context.Context, tx pgx.Tx, companyID string, k nkey, c ncond, started, ended, now time.Time) error {
	_, err := tx.Exec(ctx, `
		WITH a AS (INSERT INTO alerts (company_id, computer_name, network_id, network_name, device_name, kind, subject, detail, started_at, ended_at)
		           VALUES ($1, '', $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id)
		INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, $10 FROM a`,
		companyID, k.network, c.networkName, clip(c.deviceName), k.kind, k.subject, c.detail, started, ended, now)
	return err
}

// linkDowns adds an alert for each time a network's link was down, of the outages judged so since from: those of
// its computers that overlap one (each tells its own) one alert, from the first's start to the last's end (the
// computers back), its detail its minutes; one that overlaps an alert of the network's link down already none (its
// computers' outages judged at different turns).
func linkDowns(ctx context.Context, tx pgx.Tx, companyID string, from, now time.Time) error {
	type span struct {
		network, name string
		began, back   time.Time
	}
	var downs []span
	rows, err := tx.Query(ctx, `
		SELECT o.network_id::text, `+networkName+`, o.began, o.back
		FROM network_outages o JOIN networks n ON n.id = o.network_id
		WHERE o.company_id = $1 AND o.verdict = 'down' AND o.judged_at >= $2 ORDER BY o.network_id, o.began, o.id`, companyID, from)
	if err != nil {
		return err
	}
	var s span
	if _, err := pgx.ForEachRow(rows, []any{&s.network, &s.name, &s.began, &s.back}, func() error { downs = append(downs, s); return nil }); err != nil {
		return err
	}
	if len(downs) == 0 {
		return nil
	}
	// The outages of a network that overlap one, together
	var events []span
	for _, d := range downs {
		if n := len(events); n > 0 && events[n-1].network == d.network && !d.began.After(events[n-1].back) {
			events[n-1].back = later(events[n-1].back, d.back)
			continue
		}
		events = append(events, d)
	}
	// Each network's alerts of its link down started within the last day (by their events: an outage may be told
	// long after), MaxLinkDowns at most
	day := map[string]int{}
	rows, err = tx.Query(ctx, `
		SELECT a.network_id::text, count(*) FROM alert_events e JOIN alerts a ON a.id = e.alert_id
		WHERE e.company_id = $1 AND e.at > $2 AND NOT e.ended AND a.network_id IS NOT NULL AND a.kind = 'link' AND a.subject LIKE 'down:%'
		GROUP BY 1`, companyID, now.Add(-24*time.Hour))
	if err != nil {
		return err
	}
	var network string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&network, &n}, func() error { day[network] = n; return nil }); err != nil {
		return err
	}
	for _, e := range events {
		var told bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM alerts WHERE company_id = $1 AND network_id = $2 AND kind = 'link'
		                                           AND subject LIKE 'down:%' AND started_at <= $4 AND ended_at >= $3)`,
			companyID, e.network, e.began, e.back).Scan(&told); err != nil {
			return err
		}
		if told || day[e.network] >= MaxLinkDowns {
			continue
		}
		day[e.network]++
		minutes := int(e.back.Sub(e.began) / time.Minute) // (as the network's page says it)
		if err := point(ctx, tx, companyID, nkey{e.network, Link, "down:" + e.began.UTC().Format(time.RFC3339)},
			ncond{e.name, "", strconv.Itoa(minutes)}, e.began, e.back, now); err != nil {
			return err
		}
	}
	return nil
}

// newDevices adds an alert for each unknown device a discovery found since from: not at its network's first
// discovery (networks.discovered_at), not one marked known, not a computer of the company (computer_macs: the MAC
// addresses their inventories gave); a random address is never kept. Its device's name the one it gave, else its
// maker's (UPnP's, else its MAC address's prefix), its detail its MAC address, its first address and its prefix's
// maker. Of a network at a time, the first MaxNewDevices (by when found and MAC address), then one alert of how many
// more (more:time, the newest found), the devices found by then counted: none of them later.
func newDevices(ctx context.Context, tx pgx.Tx, companyID string, from, now time.Time) error {
	rows, err := tx.Query(ctx, `
		WITH c AS (SELECT network_id, mac, ipv4, names, upnp_maker, upnp_model, first_seen FROM network_devices
		           WHERE company_id = $1 AND last_seen >= $2 AND first_seen >= $2 AND known_name IS NULL),
		     pc AS (SELECT DISTINCT mac FROM computer_macs WHERE company_id = $1),
		     m AS (SELECT network_id, max(started_at) AS at FROM alerts
		           WHERE company_id = $1 AND kind = 'new_device' AND subject LIKE 'more:%' AND network_id IN (SELECT network_id FROM c)
		           GROUP BY network_id)
		SELECT c.network_id::text, `+networkName+`, c.mac::text, coalesce(host(c.ipv4[1]), ''), c.names, c.upnp_maker, c.upnp_model,
		       c.first_seen
		FROM c JOIN networks n ON n.id = c.network_id LEFT JOIN m ON m.network_id = c.network_id
		WHERE c.first_seen > n.discovered_at AND c.first_seen > coalesce(m.at, '-infinity')
		  AND c.mac NOT IN (SELECT mac FROM pc)
		  AND NOT EXISTS (SELECT 1 FROM alerts x WHERE x.company_id = $1 AND x.network_id = c.network_id AND x.kind = 'new_device'
		                                           AND x.subject = c.mac::text)
		ORDER BY c.network_id, c.first_seen, c.mac`, companyID, from)
	if err != nil {
		return err
	}
	type found struct {
		network, name, mac, address string
		names                       []byte
		maker, model                string
		at                          time.Time
	}
	var list []found
	var f found
	if _, err := pgx.ForEachRow(rows, []any{&f.network, &f.name, &f.mac, &f.address, &f.names, &f.maker, &f.model, &f.at}, func() error {
		list = append(list, f)
		return nil
	}); err != nil {
		return err
	}
	for i := 0; i < len(list); {
		j := i
		for j < len(list) && list[j].network == list[i].network {
			j++
		}
		for n, f := range list[i:j] {
			if n == MaxNewDevices {
				newest := list[j-1].at
				if err := point(ctx, tx, companyID, nkey{f.network, NewDevice, "more:" + newest.UTC().Format(time.RFC3339Nano)},
					ncond{f.name, "", strconv.Itoa(j - i - n)}, newest, newest, now); err != nil {
					return err
				}
				break
			}
			var names []agentproto.FoundName
			_ = json.Unmarshal(f.names, &names) // (as the discovery kept them: none read, none)
			label := networks.Device{MAC: f.mac, Names: names, Maker: f.maker, Model: f.model}.Label()
			if label == f.mac && oui.Maker(f.mac) != "" {
				label = oui.Maker(f.mac)
			}
			if err := point(ctx, tx, companyID, nkey{f.network, NewDevice, f.mac},
				ncond{f.name, label, f.mac + "\t" + f.address + "\t" + oui.Maker(f.mac)}, f.at, f.at, now); err != nil {
				return err
			}
		}
		i = j
	}
	return nil
}

// clip is a name cut to the 100 characters an alert keeps of a device's.
func clip(s string) string {
	if utf8.RuneCountInString(s) <= 100 {
		return s
	}
	return string([]rune(s)[:100])
}

// later is the later of two times.
func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
