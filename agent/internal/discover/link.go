package discover

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// A network's internet link (v1.4, docs/v1.4.md "38 Network devices and the internet link", part 38c): the server's
// name looked up by DNS, past the computer's cache; the first hop past the network's router found by a probe with a
// TTL of 2 toward its address (decided 2026-12-18), or toward agentproto.LinkPublic when the server is in the site,
// and pinged ten times (a hop that answers no ping: ten probes with a TTL of 2, a second apart, as a hop answers
// those at a limited rate); and a request to the server, timed.

// LinkEnv is what a link's measurement needs of the computer.
type LinkEnv struct {
	// Probe sends one ICMP echo with that TTL from the computer's address in the network: the address that answered
	// within the time given, in how long, and whether it was the target itself (reached) or a hop on the way whose
	// time ran out; ok false: no answer
	Probe func(to netip.Addr, ttl int, timeout time.Duration) (from netip.Addr, rtt time.Duration, reached, ok bool)
	// Lookup looks the name up by DNS, past the computer's cache: its IPv4 addresses (none: the name has no IPv4 one)
	Lookup func(ctx context.Context, name string) ([]netip.Addr, error)
	// Request makes a request to the server from the computer's address in the network
	Request func(ctx context.Context) error
}

// The gaps between probes (variables for the tests).
var (
	// ProbeGap is the time between two pings of the hop, and between two tries to find it
	ProbeGap = 300 * time.Millisecond
	// TTLGap is the time between two probes with a TTL of 2 standing in for the pings (Linux's routers answer them
	// once a second, after a few at once)
	TTLGap = time.Second
)

// The link's pace.
const (
	// ProbeWait is how long a probe waits for its answer
	ProbeWait = 2 * time.Second
	// HopTries is how many probes find the hop at most, toward each target
	HopTries = 3
	// LookupWait is how long the DNS lookup may take
	LookupWait = 10 * time.Second
	// RequestWait is how long the request to the server may take
	RequestWait = 30 * time.Second
)

// MeasureLink measures the link of the network the computer has an address of that subnet in: the server's name
// (host: a name, or an address with no lookup) looked up; the hop found toward its address, or toward
// agentproto.LinkPublic when the server is in the site (an address not public, one in the subnet; a probe reaching
// it within 2 hops, or none answered, as a server's firewall drops them) or its address isn't known; the hop pinged;
// and the request. All within some 110 seconds; stopped by ctx, what is left isn't done (told failed, or not
// answered).
func MeasureLink(ctx context.Context, env LinkEnv, host string, subnet netip.Prefix) agentproto.Link {
	l := agentproto.Link{Target: agentproto.LinkTargetPublic, Sent: agentproto.LinkProbes, DNS: agentproto.LinkNone,
		Request: agentproto.LinkFailed}
	target := agentproto.LinkPublic
	if a, err := netip.ParseAddr(host); err == nil {
		if a = a.Unmap(); a.Is4() && public(a, subnet) {
			target, l.Target = a, agentproto.LinkTargetServer
		}
	} else {
		lctx, cancel := context.WithTimeout(ctx, LookupWait)
		start := time.Now()
		addrs, err := env.Lookup(lctx, host)
		took := time.Since(start)
		cancel()
		l.DNS = agentproto.LinkFailed
		if err == nil {
			l.DNS, l.DNSTime = agentproto.LinkOK, int(min(max(took, 0), agentproto.MaxRTT*time.Millisecond)/time.Millisecond)
			if i := slices.IndexFunc(addrs, func(a netip.Addr) bool { return a.Unmap().Is4() }); i >= 0 && public(addrs[i].Unmap(), subnet) {
				target, l.Target = addrs[i].Unmap(), agentproto.LinkTargetServer
			}
		}
	}
	// The hop: toward the server, then toward the public address
	find := func(to netip.Addr) (netip.Addr, bool, bool) {
		for i := range HopTries {
			if i > 0 && !wait(ctx, ProbeGap) {
				break
			}
			if from, _, reached, ok := env.Probe(to, 2, ProbeWait); ok && (reached || agentproto.LinkHop(from)) {
				return from, reached, true
			}
		}
		return netip.Addr{}, false, false
	}
	hop, reached, found := find(target)
	if l.Target == agentproto.LinkTargetServer && (!found || reached) && ctx.Err() == nil {
		target, l.Target = agentproto.LinkPublic, agentproto.LinkTargetPublic
		hop, reached, found = find(target)
	}
	if found && !reached {
		l.Hop = hop.String()
		// Its pings; none answered, probes with a TTL of 2 in their place
		rtts := pings(ctx, ProbeGap, func() (time.Duration, bool) {
			from, rtt, reached, ok := env.Probe(hop, 64, ProbeWait)
			return rtt, ok && reached && from == hop
		})
		if len(rtts) == 0 {
			rtts = pings(ctx, TTLGap, func() (time.Duration, bool) {
				from, rtt, reached, ok := env.Probe(target, 2, ProbeWait)
				return rtt, ok && !reached && agentproto.LinkHop(from)
			})
		}
		if len(rtts) == 0 {
			l.Hop = ""
		} else {
			slices.Sort(rtts)
			l.Answered, l.RTT, l.RTTMax = len(rtts), rtts[(len(rtts)-1)/2], rtts[len(rtts)-1]
		}
	}
	if ctx.Err() == nil {
		rctx, cancel := context.WithTimeout(ctx, RequestWait)
		start := time.Now()
		err := env.Request(rctx)
		took := time.Since(start)
		cancel()
		if err == nil {
			l.Request, l.RequestMs = agentproto.LinkOK, int(min(max(took, 0), agentproto.MaxLinkRequest*time.Millisecond)/time.Millisecond)
		}
	}
	return l
}

// pings sends agentproto.LinkProbes pings that far apart (fewer when ctx ends): the round trips of those answered, in
// milliseconds.
func pings(ctx context.Context, gap time.Duration, ping func() (time.Duration, bool)) []int {
	var rtts []int
	for i := range agentproto.LinkProbes {
		if i > 0 && !wait(ctx, gap) {
			break
		}
		if rtt, ok := ping(); ok {
			rtts = append(rtts, int(min(max(rtt, 0), agentproto.MaxRTT*time.Millisecond)/time.Millisecond))
		}
	}
	return rtts
}

// public says whether the server's address is past the site's router: not a private one (nor loopback, link-local,
// CGNAT's shared space), not in the network's subnet.
func public(a netip.Addr, subnet netip.Prefix) bool {
	return a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a) && !subnet.Contains(a)
}

// shared is the address space ISPs share behind their own NAT (RFC 6598): an address there is in no site's reach
// from the internet.
var shared = netip.MustParsePrefix("100.64.0.0/10")

// wait waits d, saying false when ctx ended first.
func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
