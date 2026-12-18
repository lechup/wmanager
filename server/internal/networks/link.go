package networks

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/store"
)

// A network's internet link (v1.4, part 38c-2; docs/v1.4.md "38 Network devices and the internet link"): each
// measurement a monitoring's computer gives back (the hop past the router pinged, the server's name looked up, a
// request to the server timed; agentproto.Link), and the addresses the server sees the network's computers from (its
// public address, as their monitorings' results come), kept the company's period of checks.

// What a network's page shows of its link.
const (
	// ShownLinkChecks is how many of the link's last measurements the page lists
	ShownLinkChecks = 20
	// ShownAddresses is how many of the addresses the network was seen from the page lists
	ShownAddresses = 5
)

// LinkCheck is a measurement of a network's link: when, by which computer ("" gone, or one the person may not see),
// toward which target, the hop that answered ("" none), how many of how many pings it answered, the median and longest
// round trip (ms; -1 none), the DNS lookup's and the request's outcome and time (ms; -1 none).
type LinkCheck struct {
	At                     time.Time
	Computer, ComputerName string
	Target, Hop            string
	Sent, Answered         int
	RTT, RTTMax            int
	DNS                    string
	DNSTime                int
	Request                string
	RequestTime            int
}

// Lost is the share of the pings not answered, in percent (rounded up: one lost of ten is 10).
func (c LinkCheck) Lost() int {
	if c.Sent == 0 {
		return 0
	}
	return ((c.Sent-c.Answered)*100 + c.Sent - 1) / c.Sent
}

// LinkHour is an hour of a network's link: the pings sent and answered in its measurements, and their medians'
// average (ms; -1 none answered).
type LinkHour struct {
	At             time.Time
	Sent, Answered int
	RTT            int
}

// Lost is the share of the hour's pings not answered, in percent (rounded up).
func (h LinkHour) Lost() int { return LinkCheck{Sent: h.Sent, Answered: h.Answered}.Lost() }

// SeenFrom is a public address the server saw a network's computers from (an IPv6 one as its /64), the first and last
// time.
type SeenFrom struct {
	Address             string
	FirstSeen, LastSeen time.Time
}

// LinkDetail is a network's link as its page shows it: its last measurements (ShownLinkChecks), its hours of the last
// day, the pings sent and answered in the last 24 hours, the addresses it was seen from (ShownAddresses, the newest
// first), and the outages its computers told (ShownOutages, the newest first; part 38c-2b).
type LinkDetail struct {
	Checks    []LinkCheck
	Hours     []LinkHour
	Day       LinkHour
	Addresses []SeenFrom
	Outages   []Outage
}

// ShownOutages is how many of the outages a network's computers told its page lists.
const ShownOutages = 20

// Outage is an outage a computer of a network told (part 38c-2b): its id, when it began and ended (its first request
// that got no answer, its last), how many failed, by which computer ("" gone, or one the person may not see), and
// its verdict ("" not judged yet: reach.Down, reach.Reached, reach.Server, reach.Short).
type Outage struct {
	ID                     int64
	Began, Ended           time.Time // its first failure and its last
	Back                   time.Time // its estimated end: the computer's next contact, or another of the network's sooner
	Fails                  int
	Computer, ComputerName string
	Verdict                string
}

// Minutes is how long the outage lasted, in whole minutes: to its estimated end.
func (o Outage) Minutes() int { return int(o.Back.Sub(o.Began) / time.Minute) }

// Linked keeps a monitoring's measurement of the network's link, in the transaction that takes the work's result (one
// at that time kept once).
func Linked(ctx context.Context, tx pgx.Tx, companyID, networkID, computerID string, l agentproto.Link, now time.Time) error {
	null := func(v int, ok bool) *int {
		if !ok {
			return nil
		}
		return &v
	}
	var hop *string
	if l.Hop != "" {
		hop = &l.Hop
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO link_checks (network_id, company_id, at, computer_id, target, hop, sent, answered, rtt, rtt_max, dns, dns_ms,
		                         request, request_ms)
		VALUES ($1, $2, $3, $4, $5, $6::inet, $7, $8, $9, $10, $11, $12, $13, $14) ON CONFLICT DO NOTHING`,
		networkID, companyID, now, computerID, l.Target, hop, l.Sent, l.Answered, null(l.RTT, l.Answered > 0),
		null(l.RTTMax, l.Answered > 0), l.DNS, null(l.DNSTime, l.DNS == agentproto.LinkOK), l.Request,
		null(l.RequestMs, l.Request == agentproto.LinkOK))
	return err
}

// SeenAt notes the address the server saw a network's computer from as it gave back a monitoring's result whose
// request to the server went through: the network's public address (an IPv6 address by its /64), the newest row's last
// time when it is that address, else a new row. Nothing is noted for an address that isn't public (the server in the
// site, reached over a VPN, or behind a proxy not set as trusted: WMANAGER_TRUSTED_PROXIES), nor for a computer whose
// last poll told other networks too (its result may have gone out through another; one with another route to the
// internet that isn't a signed network, a phone's, still may: the server picks a cable's computer first).
func SeenAt(ctx context.Context, tx pgx.Tx, companyID, networkID, computerID, addr string, now time.Time) error {
	a, ok := publicAddr(addr)
	if !ok {
		return nil // not a public address: nothing to note
	}
	p := netip.PrefixFrom(a, 32)
	if a.Is6() {
		p = netip.PrefixFrom(a, 64).Masked()
	}
	var alone bool
	err := tx.QueryRow(ctx, `SELECT jsonb_array_length(networks_now) = 1 AND networks_now->0->>'id' = $2 FROM computers WHERE id = $1`,
		computerID, networkID).Scan(&alone)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !alone {
		return nil
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE network_addresses SET last_seen = greatest(last_seen, $3)
		WHERE network_id = $1 AND address = $2::inet
		  AND first_seen = (SELECT max(first_seen) FROM network_addresses WHERE network_id = $1)`, networkID, p.String(), now)
	if err != nil || tag.RowsAffected() > 0 {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO network_addresses (network_id, company_id, address, first_seen, last_seen)
	                       VALUES ($1, $2, $3::inet, $4, $4) ON CONFLICT DO NOTHING`, networkID, companyID, p.String(), now)
	return err
}

// Public says whether an address is one a site is seen from on the internet: a global unicast one, not private
// (RFC 1918, IPv6's unique local), not in the space ISPs share behind their own NAT (RFC 6598), nor IPv4's reserved
// 0/8 and 240/4.
func Public(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() || shared.Contains(a) {
		return false
	}
	return !a.Is4() || a.As4()[0] != 0 && a.As4()[0] < 240
}

// PublicAddress says whether a client's address (as the server saw it: an IPv4-mapped one, one with a zone) is public.
func PublicAddress(addr string) bool {
	_, ok := publicAddr(addr)
	return ok
}

func publicAddr(addr string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return a, false
	}
	a = a.Unmap().WithZone("")
	return a, Public(a)
}

// shared is the address space ISPs share behind their own NAT (RFC 6598).
var shared = netip.MustParsePrefix("100.64.0.0/10")

// LinkOf is a network's link for a person who sees the network (may as for visible; the computers that measured it,
// only those their rights reach).
func LinkOf(ctx context.Context, s *store.Store, accountID, companyID, networkID string, may func(string) bool, now time.Time) (
	LinkDetail, error) {
	var d LinkDetail
	networkID = strings.ToLower(networkID)
	if !isUUID(networkID) {
		return d, ErrNotFound
	}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := seen(ctx, tx, accountID, companyID, networkID, may); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT l.at, coalesce(l.computer_id, ''), coalesce(p.name, ''), l.target, coalesce(host(l.hop), ''), l.sent, l.answered,
			       coalesce(l.rtt, -1), coalesce(l.rtt_max, -1), l.dns, coalesce(l.dns_ms, -1), l.request, coalesce(l.request_ms, -1)
			FROM link_checks l LEFT JOIN computers p ON p.id = l.computer_id
			WHERE l.company_id = $1 AND l.network_id = $2 ORDER BY l.at DESC LIMIT $3`, companyID, networkID, ShownLinkChecks)
		if err != nil {
			return err
		}
		if d.Checks, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (LinkCheck, error) {
			var c LinkCheck
			err := r.Scan(&c.At, &c.Computer, &c.ComputerName, &c.Target, &c.Hop, &c.Sent, &c.Answered, &c.RTT, &c.RTTMax, &c.DNS,
				&c.DNSTime, &c.Request, &c.RequestTime)
			if c.Computer != "" && may != nil && !may(c.Computer) {
				c.Computer, c.ComputerName = "", ""
			}
			return c, err
		}); err != nil {
			return err
		}
		// The last day by the hour (from the hour 23 hours before this one: the bars and the day's sums alike)
		first := now.UTC().Truncate(time.Hour).Add(time.Hour - 24*time.Hour)
		for i := range 24 {
			d.Hours = append(d.Hours, LinkHour{At: first.Add(time.Duration(i) * time.Hour), RTT: -1})
		}
		rows, err = tx.Query(ctx, `
			SELECT date_trunc('hour', at AT TIME ZONE 'UTC'), sum(sent), sum(answered), coalesce(round(avg(rtt)), -1)
			FROM link_checks WHERE company_id = $1 AND network_id = $2 AND at >= $3 GROUP BY 1`, companyID, networkID, first)
		if err != nil {
			return err
		}
		var at time.Time
		var sent, answered, rtt int
		byHour := map[time.Time]LinkHour{}
		if _, err := pgx.ForEachRow(rows, []any{&at, &sent, &answered, &rtt}, func() error {
			h := time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), 0, 0, 0, time.UTC)
			byHour[h] = LinkHour{At: h, Sent: sent, Answered: answered, RTT: rtt}
			return nil
		}); err != nil {
			return err
		}
		for i := range d.Hours {
			if h, ok := byHour[d.Hours[i].At]; ok {
				d.Hours[i] = h
			}
		}
		if err := tx.QueryRow(ctx, `
			SELECT coalesce(sum(sent), 0), coalesce(sum(answered), 0), coalesce(round(avg(rtt)), -1)
			FROM link_checks WHERE company_id = $1 AND network_id = $2 AND at >= $3`, companyID, networkID, first).
			Scan(&d.Day.Sent, &d.Day.Answered, &d.Day.RTT); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			SELECT abbrev(address), first_seen, last_seen FROM network_addresses
			WHERE company_id = $1 AND network_id = $2 ORDER BY first_seen DESC LIMIT $3`, companyID, networkID, ShownAddresses)
		if err != nil {
			return err
		}
		if d.Addresses, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (SeenFrom, error) {
			var a SeenFrom
			return a, r.Scan(&a.Address, &a.FirstSeen, &a.LastSeen)
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			SELECT o.id, o.began, o.ended, o.back, o.fails, coalesce(o.computer_id, ''), coalesce(p.name, ''), coalesce(o.verdict, '')
			FROM network_outages o LEFT JOIN computers p ON p.id = o.computer_id
			WHERE o.company_id = $1 AND o.network_id = $2 ORDER BY o.began DESC, o.id DESC LIMIT $3`, companyID, networkID, ShownOutages)
		if err != nil {
			return err
		}
		d.Outages, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Outage, error) {
			var o Outage
			err := r.Scan(&o.ID, &o.Began, &o.Ended, &o.Back, &o.Fails, &o.Computer, &o.ComputerName, &o.Verdict)
			if o.Computer != "" && may != nil && !may(o.Computer) {
				o.Computer, o.ComputerName = "", ""
			}
			return o, err
		})
		return err
	})
	return d, err
}

// ExportOutages is a network's outages told after an id, n at most, in their order, for a company's administrator's
// export (the computers by their ids).
func ExportOutages(ctx context.Context, s *store.Store, accountID, companyID, networkID string, after int64, n int) ([]Outage, error) {
	var out []Outage
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT id, began, ended, back, fails, coalesce(computer_id, ''), coalesce(verdict, '') FROM network_outages
			WHERE company_id = $1 AND network_id = $2 AND id > $3 ORDER BY id LIMIT $4`, companyID, networkID, after, n)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Outage, error) {
			var o Outage
			return o, r.Scan(&o.ID, &o.Began, &o.Ended, &o.Back, &o.Fails, &o.Computer, &o.Verdict)
		})
		return err
	})
	return out, err
}

// ExportLinkChecks is a network's link measurements after a time, n at most, oldest first, for a company's
// administrator's export (the computers by their ids).
func ExportLinkChecks(ctx context.Context, s *store.Store, accountID, companyID, networkID string, after time.Time, n int) (
	[]LinkCheck, error) {
	var out []LinkCheck
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT at, coalesce(computer_id, ''), target, coalesce(host(hop), ''), sent, answered, coalesce(rtt, -1), coalesce(rtt_max, -1),
			       dns, coalesce(dns_ms, -1), request, coalesce(request_ms, -1)
			FROM link_checks WHERE company_id = $1 AND network_id = $2 AND at > $3 ORDER BY at LIMIT $4`, companyID, networkID, after, n)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (LinkCheck, error) {
			var c LinkCheck
			return c, r.Scan(&c.At, &c.Computer, &c.Target, &c.Hop, &c.Sent, &c.Answered, &c.RTT, &c.RTTMax, &c.DNS, &c.DNSTime,
				&c.Request, &c.RequestTime)
		})
		return err
	})
	return out, err
}

// AddressesOf is the addresses a network was seen from, oldest first, for a company's administrator's export.
func AddressesOf(ctx context.Context, tx pgx.Tx, companyID, networkID string) ([]SeenFrom, error) {
	rows, err := tx.Query(ctx, `SELECT abbrev(address), first_seen, last_seen FROM network_addresses
	                            WHERE company_id = $1 AND network_id = $2 ORDER BY first_seen`, companyID, networkID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (SeenFrom, error) {
		var a SeenFrom
		return a, r.Scan(&a.Address, &a.FirstSeen, &a.LastSeen)
	})
}

// PruneLink deletes a company's link measurements before the cut, and the addresses its networks were last seen from
// before it (retention.Keeper, by the company's period of checks): how many of each.
func PruneLink(ctx context.Context, tx pgx.Tx, companyID string, cut time.Time) (checks, addresses int64, _ error) {
	tag, err := tx.Exec(ctx, `DELETE FROM link_checks WHERE company_id = $1 AND at < $2`, companyID, cut)
	if err != nil {
		return 0, 0, err
	}
	addrs, err := tx.Exec(ctx, `DELETE FROM network_addresses WHERE company_id = $1 AND last_seen < $2`, companyID, cut)
	return tag.RowsAffected(), addrs.RowsAffected(), err
}
