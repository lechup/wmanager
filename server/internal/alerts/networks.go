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

	"github.com/jackc/pgx/v5"
)

// nkey is a network's alert: its network, kind and subject (a watched device's id, and a supply's place).
type nkey struct{ network, kind, subject string }

// ncond is what a network's alert starts with: its network's and device's names, and its detail.
type ncond struct{ networkName, deviceName, detail string }

// supplyRead is a printer's supply as the newest SNMP read has it (agentproto.Supply).
type supplyRead struct {
	Name  string `json:"name"`
	Level int    `json:"level"`
	Max   int    `json:"max"`
}

// networkAlerts evaluates the company's alerts about its networks' devices (v1.4, part 38d), as EvaluateCompany does
// its computers': one opens for each condition without one open; an open one ends when its condition is known gone
// (its device answering again; its supply at SupplyBelow % or more, or gone from the newest read), its device is no
// longer watched (or its network removed, or its SNMP secret taken away, for a supply), or its kind is turned off;
// one whose device's state isn't known now (no new check, no read, a level the printer doesn't tell) stays.
//
// A device is down for DeviceDown when its checks since it was last up, each within DeviceDown of the one before
// (watched all along: an office's computers off for the night, then on, don't make the night a time down), span
// DeviceDown up to the newest, itself not older than DeviceDown; read from the checks of the last 2 DeviceDown only
// (the same: checks within DeviceDown of each other back past the newest's DeviceDown have one within 2 of them).
// With both kinds off, the open ones only end.
func networkAlerts(ctx context.Context, tx pgx.Tx, set Settings, companyID string, now time.Time) error {
	if !slices.ContainsFunc(NetworkKinds, set.On) {
		return settleNetworkAlerts(ctx, tx, set, companyID, now, nil, nil, nil, nil, nil)
	}
	want := map[nkey]ncond{}
	gone := map[nkey]bool{}        // its condition known gone
	watched := map[string]string{} // the watched devices' networks, by id
	read := map[string]bool{}      // the devices with an SNMP secret and a read of supplies
	snmpOn := map[string]bool{}    // the devices with an SNMP secret
	rows, err := tx.Query(ctx, `
		SELECT w.id::text, w.network_id::text, CASE WHEN n.name <> '' THEN n.name ELSE n.subnet::text END,
		       w.name, c.up, c.at,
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
	var id, network, networkName, name string
	var up *bool
	var newest, downSince *time.Time
	var supplies []byte
	var readAt *time.Time
	var snmp bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &network, &networkName, &name, &up, &newest, &downSince, &supplies, &readAt, &snmp}, func() error {
		watched[id] = network
		snmpOn[id] = snmp
		// Down: its newest check found it down, DeviceDown after the first of its checks watched all along
		k := nkey{network, Device, id}
		switch {
		case up == nil: // never checked: not known
		case *up:
			gone[k] = true
		case downSince != nil && newest.Sub(*downSince) >= DeviceDown && now.Sub(*newest) <= DeviceDown:
			want[k] = ncond{networkName, name, ""}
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
		read[id] = true
		for i, s := range list {
			k := nkey{network, Supply, id + ":" + strconv.Itoa(i) + ":" + s.Name}
			switch {
			case s.Max <= 0 || s.Level < 0, s.Level*100 < SupplyBelow*s.Max && (readAt == nil || now.Sub(*readAt) > SupplyFresh):
				gone[k] = false // there, not known (or known too long ago to open one)
			case s.Level*100 < SupplyBelow*s.Max:
				want[k] = ncond{networkName, name, s.Name + "\t" + strconv.Itoa(s.Level*100/s.Max)}
			default:
				gone[k] = true
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return settleNetworkAlerts(ctx, tx, set, companyID, now, want, gone, watched, read, snmpOn)
}

// settleNetworkAlerts ends the company's open alerts of its networks whose condition is known gone (gone: true; false
// there but not known), whose device isn't watched (watched: its network), whose supply is gone from the read or whose
// device's SNMP secret was taken away (read, snmpOn), or whose kind is off, then starts those wanted not open.
func settleNetworkAlerts(ctx context.Context, tx pgx.Tx, set Settings, companyID string, now time.Time, want map[nkey]ncond, gone map[nkey]bool,
	watched map[string]string, read, snmpOn map[string]bool) error {
	for k := range want {
		if !set.On(k.kind) {
			delete(want, k)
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
		_, wanted := want[k]
		known, there := gone[k]
		switch {
		case wanted:
		case !set.On(k.kind) || k.network == "" || watched[device] != k.network, known, // its network removed: ""
			k.kind == Supply && (!snmpOn[device] || read[device] && !there): // its secret taken away, gone from the read
			ends = append(ends, aid)
			return nil
		}
		open[k] = true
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
	for _, k := range slices.SortedFunc(maps.Keys(want), func(a, b nkey) int {
		return cmp.Or(strings.Compare(a.network, b.network), slices.Index(Kinds, a.kind)-slices.Index(Kinds, b.kind),
			strings.Compare(a.subject, b.subject))
	}) {
		if open[k] {
			continue
		}
		c := want[k]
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
