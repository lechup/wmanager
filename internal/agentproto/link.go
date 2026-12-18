package agentproto

import (
	"net/netip"
	"time"

	"github.com/lechup/wmanager/verify"
)

// The internet link of a site's network (v1.4, docs/v1.4.md "38 Network devices and the internet link", part 38c): the
// computer a monitoring is given to measures it too, devices or none. It finds the first hop past the network's
// router by a probe with a TTL of 2 toward the server's address (decided 2026-12-18), or, the server in the site (its
// address a private one, reached within 2 hops, or the probes toward it unanswered), toward LinkPublic, which it
// never reaches: it dies at that hop, which answers that its time ran out. It pings that hop ten times (one that
// answers no ping: ten probes with a TTL of 2 in their place): how many it answered, in how long. And the server's
// name resolved by DNS, past the computer's cache, and the time a request to the server takes. The
// computer's requests that couldn't reach the server are noted (Outage), and given to it when they reach it again.

// LinkProbes is how many pings a link's measurement sends to the hop past the router.
const LinkProbes = 10

// LinkPublic is the address the probes with a TTL of 2 go toward when the server is in the site: a public one, which
// they never reach (they end at the hop past the router).
var LinkPublic = netip.MustParseAddr("1.1.1.1")

// The probes' targets.
const (
	LinkTargetServer = "server" // the server's address
	LinkTargetPublic = "public" // LinkPublic: the server in the site, or its address not known
)

// The DNS lookup's and the request's outcome.
const (
	LinkOK     = "ok"     // done, in the milliseconds told
	LinkFailed = "failed" // failed, or no answer within its time
	LinkNone   = "none"   // nothing to do: the server's address is an IP address, no name to look up
)

// MaxLinkRequest is the longest a request to the server may be told to take, in milliseconds.
const MaxLinkRequest = 30000

// Link is a network's link as a computer measured it: the probes' target, the hop past the router that answered
// them ("" none answered), how many of LinkProbes it answered, their median round trip and the longest, in
// milliseconds; the server's name looked up by DNS and the time it took; and a request to the server and its time.
type Link struct {
	Target    string `json:"target"`
	Hop       string `json:"hop,omitzero"`
	Sent      int    `json:"sent"`
	Answered  int    `json:"answered"`
	RTT       int    `json:"rtt_ms,omitzero"`
	RTTMax    int    `json:"rtt_max_ms,omitzero"`
	DNS       string `json:"dns"`
	DNSTime   int    `json:"dns_ms,omitzero"`
	Request   string `json:"request"`
	RequestMs int    `json:"request_ms,omitzero"`
}

// Valid says whether a link's measurement is one a computer gives: LinkProbes sent, a hop (a unicast IPv4 address)
// only when some answered, the round trips within MaxRTT only then, the median not above the longest; a DNS lookup's
// and a request's outcome, each with a time only when done.
func (l Link) Valid() bool {
	if l.Target != LinkTargetServer && l.Target != LinkTargetPublic || l.Sent != LinkProbes || l.Answered < 0 ||
		l.Answered > l.Sent {
		return false
	}
	if l.Answered == 0 {
		if l.Hop != "" || l.RTT != 0 || l.RTTMax != 0 {
			return false
		}
	} else {
		a, err := netip.ParseAddr(l.Hop)
		if err != nil || !LinkHop(a) || a.String() != l.Hop || l.RTT < 0 || l.RTT > l.RTTMax || l.RTTMax > MaxRTT {
			return false
		}
	}
	switch l.DNS {
	case LinkOK:
		if l.DNSTime < 0 || l.DNSTime > MaxRTT {
			return false
		}
	case LinkFailed, LinkNone:
		if l.DNSTime != 0 {
			return false
		}
	default:
		return false
	}
	switch l.Request {
	case LinkOK:
		return l.RequestMs >= 0 && l.RequestMs <= MaxLinkRequest
	case LinkFailed:
		return l.RequestMs == 0
	}
	return false
}

// LinkHop says whether an address is one a hop may answer from: an IPv4 unicast one (private ones too: a provider's
// modem before its network), not loopback, link-local, multicast, "this network" (0.0.0.0/8) or reserved (240/4).
func LinkHop(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && a.As4()[0] != 0 && a.As4()[0] < 240
}

// Outage is a stretch of time a computer in signed networks couldn't reach the server (no answer at all: not one the
// server, or a proxy before it, refused): from its first request that failed to its last, how many failed, and the
// networks it was in (the poll's). The server tells from them, and from the other networks' computers reaching it
// meanwhile, whether a network's link was down (part 38c-2).
type Outage struct {
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Fails    int       `json:"fails"`
	Networks []string  `json:"networks"`
}

// The outages' limits.
const (
	// OutageLeast is the shortest outage a computer tells: from its first failure to its last (shorter ones are a
	// server's restart, a moment's blip)
	OutageLeast = time.Minute
	// MaxOutages is how many outages a computer keeps to give at most (the oldest dropped)
	MaxOutages = 20
	// MaxOutage is the longest an outage may be told to last
	MaxOutage = 30 * 24 * time.Hour
	// OutageGap is the longest an outage's failures are apart: a longer gap (the computer asleep) ends it, the next
	// failure beginning another (in signed networks the agent asks again within a minute and a half of a poll with
	// no answer, a connection failing within 30 seconds with the link down; its other sends between two polls, each 2
	// minutes and 20 seconds at most, may make the gap longer: the outage split, never one made of two)
	OutageGap = 10 * time.Minute
)

// ValidOutages says whether a computer's outages are ones it gives: MaxOutages at most, each OutageLeast long at
// least and MaxOutage at most, with two failures or more, in signed networks (each a server's id, once, as a poll
// tells them: verify.MaxNetworks at most), in their order, none overlapping another.
func ValidOutages(os []Outage) bool {
	if len(os) == 0 || len(os) > MaxOutages {
		return false
	}
	for i, o := range os {
		if o.From.IsZero() || o.To.Sub(o.From) < OutageLeast || o.To.Sub(o.From) > MaxOutage || o.Fails < 2 ||
			i > 0 && !o.From.After(os[i-1].To) || len(o.Networks) == 0 || len(o.Networks) > verify.MaxNetworks {
			return false
		}
		seen := map[string]bool{}
		for _, n := range o.Networks {
			if !verify.ValidNetworkID(n) || seen[n] {
				return false
			}
			seen[n] = true
		}
	}
	return true
}
