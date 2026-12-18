package networks

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/oui"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// A network's watched devices (v1.4, part 38a-2; docs/v1.4.md "38 Network devices and the internet link"): devices an
// administrator watches in a network with a site, a found one by its MAC address, or one added by hand by its address
// (its MAC address learned at its first check). A computer of the state in the network checks them every few minutes
// when the signed state turns monitoring on there (work.Monitor), each check kept the company's period of checks.
// Seen by all who see the network: a watched device isn't a computer. A device an administrator picked one of the
// network's SNMP secrets for is also read over SNMP every SNMPEvery (part 38b-2), its newest read kept with it.

// The watched devices' limits.
const (
	// MaxWatched is how many devices a network may have watched: a monitoring checks them all
	MaxWatched = agentproto.MaxWatched
	// ShownChecks is how many of a device's last checks its page lists
	ShownChecks = 50
	// ChartDays is how many days its page draws by the hour, at most
	ChartDays = 7
	// SNMPEvery is how often a device with an SNMP secret is read: a monitoring names its secret when it wasn't named
	// in this time, or the last that named it got no read back (expired, refused)
	SNMPEvery = 15 * time.Minute
)

// Errors of the watched devices.
var (
	ErrWatchAddress = errors.New("networks: not a host's address of the network's subnet")
	ErrWatchTaken   = errors.New("networks: a device of the network is watched at that address, or with that MAC address, already")
	ErrWatchFull    = errors.New("networks: the network has as many watched devices as it may")
	ErrNoWatched    = errors.New("networks: no such watched device")
	ErrSNMPSecret   = errors.New("networks: not a secret's name")
)

// Watched is a watched device as the panel shows it, with its last check (LastAt zero: none yet).
type Watched struct {
	ID      string
	Name    string
	Address string
	MAC     string // "" not known yet (added by hand, not checked yet)
	Maker   string // by the MAC address's prefix ("" not known)
	AddedBy string // the administrator's name ("" an account since removed)
	AddedAt time.Time
	LastAt  time.Time
	Up      bool
	RTT     int    // the last ping's round trip, ms (-1: not answered)
	Other   string // another device's MAC address at its address (not up)
	// another device at its address, its MAC address not shown: a random one (not kept), or a company computer's
	// outside the person's rights
	OtherRandom, OtherHidden bool
	// SNMP is the secret its SNMP credentials are in ("" not read over SNMP); SNMPAt when a computer last tried to
	// read it (zero: never), SNMPError why nothing was read then ("" it was); SNMPRead what it last gave, at SNMPReadAt
	// (nil: nothing yet)
	SNMP       string
	SNMPAt     time.Time
	SNMPError  string
	SNMPRead   *agentproto.SNMPRead
	SNMPReadAt time.Time
}

// DeviceCheck is one of a watched device's checks.
type DeviceCheck struct {
	At           time.Time
	Computer     string // the computer that checked ("" gone, or one the person may not see)
	ComputerName string
	Answered     bool
	RTT          int    // ms (-1: not answered)
	MAC          string // the MAC address at its address ("" none, or not shown)
	Random       bool   // a random MAC address was there (not kept)
	Hidden       bool   // a company computer's, outside the person's rights
	Up           bool
}

// Hour is a watched device's checks in an hour, and how many found it up.
type Hour struct {
	At         time.Time
	Checks, Up int
}

// Share is checks over a time, and how many found the device up.
type Share struct{ Checks, Up int }

// Percent is the share of the checks that found it up, in whole percents (-1: no checks).
func (s Share) Percent() int {
	if s.Checks == 0 {
		return -1
	}
	return s.Up * 100 / s.Checks
}

// WatchedDetail is a watched device's page: the device, its last checks (ShownChecks), its checks by the hour of the
// last days (ChartDays at most, oldest first), and the shares up in the last day, week and period kept.
type WatchedDetail struct {
	Watched
	Checks          []DeviceCheck
	Hours           []Hour
	Day, Week, Kept Share
	KeptDays        int
}

// Watch watches a device of a network with a site, for one of the company's administrators: a found device by its MAC
// address (at its first address now; not a company's computer, whose agent tells of it), or one by its address (a
// host's of the network's subnet), with the name given; in the company's audit log as network.watch. It returns the
// watched device's id.
func Watch(ctx context.Context, s *store.Store, accountID, companyID, networkID, mac, address, name string, now time.Time) (string, error) {
	networkID = strings.ToLower(networkID)
	if !isUUID(networkID) {
		return "", ErrNotFound
	}
	name = strings.TrimSpace(name)
	if name == "" || !ValidName(name) {
		return "", ErrDeviceName
	}
	if mac != "" {
		m, ok := agentproto.NormalMAC(mac)
		if !ok {
			return "", ErrNoDevice
		}
		mac = m
	}
	var id string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		// The network's lock: its watched devices counted one at a time, and none added while a discovery or a
		// monitoring given back changes them (an address or a MAC address it takes)
		if err := Lock(ctx, tx, networkID); err != nil {
			return err
		}
		var subnet string
		var sited bool
		err := tx.QueryRow(ctx, `SELECT subnet::text, site_id IS NOT NULL FROM networks WHERE company_id = $1 AND id = $2`,
			companyID, networkID).Scan(&subnet, &sited)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !sited {
			return ErrNoDevice
		}
		if mac != "" {
			computers, err := computerMACs(ctx, tx, companyID)
			if err != nil {
				return err
			}
			if _, ok := computers[mac]; ok {
				return ErrNoDevice
			}
			var addrs []string
			err = tx.QueryRow(ctx, `SELECT ipv4::text[] FROM network_devices WHERE network_id = $1 AND mac = $2::macaddr`,
				networkID, mac).Scan(&addrs)
			if errors.Is(err, pgx.ErrNoRows) || err == nil && len(addrs) == 0 {
				return ErrNoDevice
			}
			if err != nil {
				return err
			}
			address = strings.TrimSuffix(addrs[0], "/32")
		}
		p, err := netip.ParsePrefix(subnet)
		if err != nil {
			return err
		}
		a, err := netip.ParseAddr(strings.TrimSpace(address))
		if err != nil || !agentproto.ValidWatched([]agentproto.Watched{{ID: "00000000-0000-4000-8000-000000000000", Address: a.String()}}, p) {
			return ErrWatchAddress
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM watched_devices WHERE network_id = $1`, networkID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxWatched {
			return ErrWatchFull
		}
		err = tx.QueryRow(ctx, `INSERT INTO watched_devices (network_id, company_id, name, address, mac, added_by, added_at)
		                        VALUES ($1, $2, $3, $4::inet, nullif($5, '')::macaddr, $6, $7) RETURNING id`,
			networkID, companyID, name, a.String(), mac, accountID, now).Scan(&id)
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" { // unique_violation
			return ErrWatchTaken
		}
		if err != nil {
			return err
		}
		detail := map[string]any{"network": networkID, "device": id, "name": name, "address": a.String()}
		if mac != "" {
			detail["mac"] = mac
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "network.watch", detail)
		return err
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// Unwatch stops watching a device, for one of the company's administrators: the device and its checks deleted; in
// the company's audit log as network.unwatch.
func Unwatch(ctx context.Context, s *store.Store, accountID, companyID, networkID, id string) error {
	networkID, id = strings.ToLower(networkID), strings.ToLower(id)
	if !isUUID(networkID) || !isUUID(id) {
		return ErrNoWatched
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var name, address string
		err := tx.QueryRow(ctx, `DELETE FROM watched_devices WHERE company_id = $1 AND network_id = $2 AND id = $3
		                         RETURNING name, host(address)`, companyID, networkID, id).Scan(&name, &address)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoWatched
		}
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "network.unwatch",
			map[string]any{"network": networkID, "device": id, "name": name, "address": address})
		return err
	})
}

// SetSNMP picks the secret a watched device's SNMP credentials are in, for one of the company's administrators ("":
// none, the device no longer read); its last try and read forgotten (another secret's, or none's), and a monitoring
// naming the one before keeps nothing (Checked); in the company's audit log as network.watch.snmp. The
// secret is read only while the company's newest signed state lists it for the network (the panel offers those the
// signed state or the next one lists there), and only once the device's MAC address is known.
func SetSNMP(ctx context.Context, s *store.Store, accountID, companyID, networkID, id, secret string) error {
	networkID, id = strings.ToLower(networkID), strings.ToLower(id)
	if !isUUID(networkID) || !isUUID(id) {
		return ErrNoWatched
	}
	if secret != "" && verify.CheckSecretName(secret) != nil {
		return ErrSNMPSecret
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		if err := Lock(ctx, tx, networkID); err != nil { // (a monitoring given back writes its reads)
			return err
		}
		var name, was string
		err := tx.QueryRow(ctx, `SELECT name, coalesce(snmp, '') FROM watched_devices WHERE company_id = $1 AND network_id = $2 AND id = $3
		                         FOR UPDATE`, companyID, networkID, id).Scan(&name, &was)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoWatched
		}
		if err != nil || was == secret {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE watched_devices SET snmp = nullif($2, ''), snmp_asked_at = NULL, snmp_at = NULL, snmp_error = NULL,
			       snmp_read = NULL, snmp_read_at = NULL
			WHERE id = $1`, id, secret); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "network.watch.snmp",
			map[string]any{"network": networkID, "device": id, "name": name, "secret": secret})
		return err
	})
}

// hider says which MAC addresses a person isn't shown in the checks: a company computer's outside their rights (may
// as for visible; nil, an administrator: none), as the devices' list doesn't list one.
func hider(ctx context.Context, tx pgx.Tx, companyID string, may func(string) bool) (func(string) bool, error) {
	if may == nil {
		return func(string) bool { return false }, nil
	}
	computers, err := computerMACs(ctx, tx, companyID)
	if err != nil {
		return nil, err
	}
	return func(mac string) bool {
		pc, ok := computers[mac]
		return ok && !may(pc[0])
	}, nil
}

// watchedRows is the network's watched devices (one: id given) with their last checks, by their addresses, the MAC
// addresses hide says not shown.
func watchedRows(ctx context.Context, tx pgx.Tx, companyID, networkID, id string, hide func(string) bool) ([]Watched, error) {
	rows, err := tx.Query(ctx, `
		SELECT w.id, w.name, host(w.address), coalesce(w.mac::text, ''), coalesce(a.name, ''), w.added_at,
		       c.at, coalesce(c.up, false), coalesce(c.rtt, -1), coalesce(c.mac::text, ''), coalesce(c.random, false),
		       coalesce(w.snmp, ''), w.snmp_at, coalesce(w.snmp_error, ''), w.snmp_read, w.snmp_read_at
		FROM watched_devices w LEFT JOIN accounts a ON a.id = w.added_by
		LEFT JOIN LATERAL (SELECT at, up, rtt, mac, random FROM device_checks WHERE device_id = w.id ORDER BY at DESC LIMIT 1) c ON true
		WHERE w.company_id = $1 AND w.network_id = $2 AND ($3 = '' OR w.id::text = $3)
		ORDER BY w.address, w.id`, companyID, networkID, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Watched, error) {
		var w Watched
		var at, snmpAt, readAt *time.Time
		var checkMAC string
		var random bool
		if err := r.Scan(&w.ID, &w.Name, &w.Address, &w.MAC, &w.AddedBy, &w.AddedAt, &at, &w.Up, &w.RTT, &checkMAC, &random,
			&w.SNMP, &snmpAt, &w.SNMPError, &w.SNMPRead, &readAt); err != nil {
			return w, err
		}
		if snmpAt != nil {
			w.SNMPAt = *snmpAt
		}
		if readAt != nil {
			w.SNMPReadAt = *readAt
		}
		if at != nil {
			w.LastAt = *at
		}
		if at != nil && !w.Up {
			switch {
			case random:
				w.OtherRandom = true
			case checkMAC != "" && hide(checkMAC):
				w.OtherHidden = true
			default:
				w.Other = checkMAC
			}
		}
		w.Maker = oui.Maker(w.MAC)
		return w, nil
	})
}

// ListWatched is a network's watched devices a person sees (may as for visible: those who see the network see them
// all), by their addresses.
func ListWatched(ctx context.Context, s *store.Store, accountID, companyID, networkID string, may func(string) bool) ([]Watched, error) {
	networkID = strings.ToLower(networkID)
	if !isUUID(networkID) {
		return nil, ErrNotFound
	}
	var out []Watched
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := seen(ctx, tx, accountID, companyID, networkID, may); err != nil {
			return err
		}
		hide, err := hider(ctx, tx, companyID, may)
		if err != nil {
			return err
		}
		out, err = watchedRows(ctx, tx, companyID, networkID, "", hide)
		return err
	})
	return out, err
}

// seen checks that a person of the company sees the network (may as for visible).
func seen(ctx context.Context, tx pgx.Tx, accountID, companyID, networkID string, may func(string) bool) error {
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
	return nil
}

// WatchedOf is a watched device's page for a person who sees its network (may as for visible; the computers that
// checked it, only those their rights reach), with the checks of the last days (1 to the company's period of checks).
func WatchedOf(ctx context.Context, s *store.Store, accountID, companyID, networkID, id string, may func(string) bool, days int,
	now time.Time) (WatchedDetail, error) {
	var d WatchedDetail
	networkID, id = strings.ToLower(networkID), strings.ToLower(id)
	if !isUUID(networkID) || !isUUID(id) {
		return d, ErrNoWatched
	}
	days = max(days, 1)
	d.KeptDays = days
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := seen(ctx, tx, accountID, companyID, networkID, may); err != nil {
			return err
		}
		hide, err := hider(ctx, tx, companyID, may)
		if err != nil {
			return err
		}
		ws, err := watchedRows(ctx, tx, companyID, networkID, id, hide)
		if err != nil {
			return err
		}
		if len(ws) == 0 {
			return ErrNoWatched
		}
		d.Watched = ws[0]
		// The shares up, and the hours of the chart
		chartDays := min(days, ChartDays)
		first := now.UTC().Truncate(time.Hour).Add(time.Hour - time.Duration(chartDays)*24*time.Hour)
		for i := range chartDays * 24 {
			d.Hours = append(d.Hours, Hour{At: first.Add(time.Duration(i) * time.Hour)})
		}
		rows, err := tx.Query(ctx, `
			SELECT date_trunc('hour', at AT TIME ZONE 'UTC'), count(*), count(*) FILTER (WHERE up)
			FROM device_checks WHERE device_id = $1 AND at >= $2 GROUP BY 1`, id, first)
		if err != nil {
			return err
		}
		var at time.Time
		var n, up int
		byHour := map[time.Time][2]int{}
		if _, err := pgx.ForEachRow(rows, []any{&at, &n, &up}, func() error {
			byHour[time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), 0, 0, 0, time.UTC)] = [2]int{n, up}
			return nil
		}); err != nil {
			return err
		}
		for i := range d.Hours {
			c := byHour[d.Hours[i].At]
			d.Hours[i].Checks, d.Hours[i].Up = c[0], c[1]
		}
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE at >= $2), count(*) FILTER (WHERE at >= $2 AND up),
			       count(*) FILTER (WHERE at >= $3), count(*) FILTER (WHERE at >= $3 AND up),
			       count(*), count(*) FILTER (WHERE up)
			FROM device_checks WHERE device_id = $1 AND at >= $4`,
			id, now.Add(-24*time.Hour), now.Add(-7*24*time.Hour), now.Add(-time.Duration(days)*24*time.Hour)).
			Scan(&d.Day.Checks, &d.Day.Up, &d.Week.Checks, &d.Week.Up, &d.Kept.Checks, &d.Kept.Up); err != nil {
			return err
		}
		// The last checks, with the computers' names the person may see
		rows, err = tx.Query(ctx, `
			SELECT c.at, coalesce(c.computer_id, ''), coalesce(p.name, ''), c.answered, coalesce(c.rtt, -1), coalesce(c.mac::text, ''),
			       c.random, c.up
			FROM device_checks c LEFT JOIN computers p ON p.id = c.computer_id
			WHERE c.device_id = $1 ORDER BY c.at DESC LIMIT $2`, id, ShownChecks)
		if err != nil {
			return err
		}
		d.Checks, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (DeviceCheck, error) {
			var c DeviceCheck
			err := r.Scan(&c.At, &c.Computer, &c.ComputerName, &c.Answered, &c.RTT, &c.MAC, &c.Random, &c.Up)
			if c.Computer != "" && may != nil && !may(c.Computer) {
				c.Computer, c.ComputerName = "", ""
			}
			if c.MAC != "" && hide(c.MAC) {
				c.MAC, c.Hidden = "", true
			}
			return c, err
		})
		return err
	})
	return d, err
}

// Asked is a network's watched devices as a monitoring hands them (at most MaxWatched, by their addresses), each one
// a computer takes in a network of that subnet (agentproto.ValidWatched), the network's lock held. A device's SNMP
// secret is named when the newest signed state lists it for the network (snmp), its MAC address is known, and it is
// due: not named in the last SNMPEvery, or the last that named it got no read back; those named are noted so.
func Asked(ctx context.Context, tx pgx.Tx, networkID string, subnet netip.Prefix, snmp []string, now time.Time) ([]agentproto.Watched, error) {
	rows, err := tx.Query(ctx, `
		SELECT id::text, host(address), coalesce(mac::text, ''),
		       CASE WHEN mac IS NOT NULL AND snmp = ANY($3::text[])
		                 AND (snmp_asked_at IS NULL OR snmp_asked_at <= $4 OR snmp_at IS NULL OR snmp_at < snmp_asked_at)
		            THEN snmp ELSE '' END
		FROM watched_devices WHERE network_id = $1 ORDER BY address, id LIMIT $2`, networkID, MaxWatched, snmp, now.Add(-SNMPEvery))
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (agentproto.Watched, error) {
		var w agentproto.Watched
		return w, r.Scan(&w.ID, &w.Address, &w.MAC, &w.SNMP)
	})
	if err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(w agentproto.Watched) bool { return !agentproto.ValidWatched([]agentproto.Watched{w}, subnet) })
	var named []string
	for _, w := range list {
		if w.SNMP != "" {
			named = append(named, w.ID)
		}
	}
	if len(named) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE watched_devices SET snmp_asked_at = $2 WHERE id = ANY($1::uuid[])`, named, now); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// Checked keeps a monitoring's checks of the devices it handed (asked), in the transaction that takes the work's
// result (the network's lock held): each device still watched up when the MAC address at its address is its own,
// or, not known yet, when anything answered there (its MAC address then learned, unless another watched device of
// the network has it, or it is a company computer's, or a random one); another device's MAC address there is kept
// with the check, a random one only said (decision 5: not kept one by one). A device's SNMP read (part 38b-2) is kept
// as its newest try, and, read, as its newest read, while the device's secret is still the one the work named.
func Checked(ctx context.Context, tx pgx.Tx, companyID, networkID, computerID string, asked []agentproto.Watched,
	checks []agentproto.Check, now time.Time) error {
	rows, err := tx.Query(ctx, `SELECT id::text, coalesce(mac::text, '') FROM watched_devices WHERE network_id = $1 ORDER BY id FOR UPDATE`,
		networkID)
	if err != nil {
		return err
	}
	known := map[string]string{}
	var id, mac string
	if _, err := pgx.ForEachRow(rows, []any{&id, &mac}, func() error { known[id] = mac; return nil }); err != nil {
		return err
	}
	taken := map[string]bool{}
	for _, m := range known {
		if m != "" {
			taken[m] = true
		}
	}
	var computers map[string][2]string // read once, when a MAC address may be learned
	b := &pgx.Batch{}
	for i, c := range checks {
		if i >= len(asked) || c.ID != asked[i].ID {
			return errors.New("networks: checks not of the devices asked")
		}
		own, ok := known[c.ID]
		if !ok { // no longer watched
			continue
		}
		random := c.MAC != "" && agentproto.RandomMAC(c.MAC)
		var up bool
		switch {
		case own != "":
			up = c.MAC == own || c.MAC == "" && c.Answered
		default:
			up = c.Answered || c.MAC != ""
			if c.MAC == "" || random || taken[c.MAC] {
				break
			}
			if computers == nil {
				if computers, err = computerMACs(ctx, tx, companyID); err != nil {
					return err
				}
			}
			if _, ok := computers[c.MAC]; !ok { // a company computer is told of by its agent
				b.Queue(`UPDATE watched_devices SET mac = $2::macaddr WHERE id = $1 AND mac IS NULL`, c.ID, c.MAC)
				taken[c.MAC] = true
			}
		}
		var rtt *int
		if c.Answered {
			rtt = &c.RTT
		}
		mac := c.MAC
		if random {
			mac = ""
		}
		b.Queue(`INSERT INTO device_checks (device_id, company_id, at, computer_id, answered, rtt, mac, random, up)
		         VALUES ($1, $2, $3, $4, $5, $6, nullif($7, '')::macaddr, $8, $9) ON CONFLICT DO NOTHING`,
			c.ID, companyID, now, computerID, c.Answered, rtt, mac, random, up)
		if c.SNMP != nil {
			var read *string
			if c.SNMP.Error == "" {
				raw, err := json.Marshal(c.SNMP)
				if err != nil {
					return err
				}
				read = new(string(raw))
			}
			b.Queue(`UPDATE watched_devices SET snmp_at = $2, snmp_error = nullif($3, ''),
			                snmp_read = coalesce($4::jsonb, snmp_read), snmp_read_at = CASE WHEN $4::jsonb IS NULL THEN snmp_read_at ELSE $2 END
			         WHERE id = $1 AND snmp = $5`, c.ID, now, c.SNMP.Error, read, asked[i].SNMP)
		}
	}
	return tx.SendBatch(ctx, b).Close()
}

// ExportChecks is a page of a watched device's checks for one of its company's administrators (the company's export),
// oldest first, after the time given (zero: from the first), at most n.
func ExportChecks(ctx context.Context, s *store.Store, accountID, companyID, deviceID string, after time.Time, n int) ([]DeviceCheck, error) {
	var out []DeviceCheck
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT at, coalesce(computer_id, ''), answered, coalesce(rtt, -1), coalesce(mac::text, ''), random, up
		                            FROM device_checks WHERE company_id = $1 AND device_id = $2 AND at > $3 ORDER BY at LIMIT $4`,
			companyID, deviceID, after, n)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (DeviceCheck, error) {
			var c DeviceCheck
			return c, r.Scan(&c.At, &c.Computer, &c.Answered, &c.RTT, &c.MAC, &c.Random, &c.Up)
		})
		return err
	})
	return out, err
}

// PruneChecks deletes a company's checks of its watched devices before the cut (retention.Keeper, by the company's
// period of checks).
func PruneChecks(ctx context.Context, tx pgx.Tx, companyID string, cut time.Time) (int64, error) {
	tag, err := tx.Exec(ctx, `DELETE FROM device_checks WHERE company_id = $1 AND at < $2`, companyID, cut)
	return tag.RowsAffected(), err
}
