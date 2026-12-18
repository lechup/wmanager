package discover

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// fakeLink is a network whose router's next hop answers probes with a TTL of 2 (and pings, unless deaf), and a DNS
// and a server.
type fakeLink struct {
	mu       sync.Mutex
	hop      netip.Addr
	near     netip.Addr // an address reached within 2 hops (the server in the site)
	silent   netip.Addr // an address whose probes nothing answers (a server's firewall drops them)
	deaf     bool       // the hop answers no ping
	lost     map[int]bool
	sent     []string
	addrs    []netip.Addr
	lookupOK bool
	looked   []string
	reqErr   error
	cancel   func() // called at the probe of that number
	cancelAt int
}

func (f *fakeLink) env() LinkEnv {
	return LinkEnv{
		Probe: func(to netip.Addr, ttl int, timeout time.Duration) (netip.Addr, time.Duration, bool, bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.sent = append(f.sent, to.String()+"/"+map[bool]string{true: "2", false: "ping"}[ttl == 2])
			n := len(f.sent)
			if f.cancel != nil && n == f.cancelAt {
				f.cancel()
			}
			switch {
			case f.lost[n], to == f.silent:
				return netip.Addr{}, 0, false, false
			case to == f.near:
				return to, time.Millisecond, true, true
			case ttl != 2 && to == f.hop && !f.deaf:
				return f.hop, time.Duration(n) * time.Millisecond, true, true
			case ttl != 2:
				return netip.Addr{}, 0, false, false
			}
			return f.hop, time.Duration(n) * time.Millisecond, false, true
		},
		Lookup: func(ctx context.Context, name string) ([]netip.Addr, error) {
			f.looked = append(f.looked, name)
			if !f.lookupOK {
				return nil, errors.New("no such host")
			}
			return f.addrs, nil
		},
		Request: func(ctx context.Context) error { return f.reqErr },
	}
}

func TestMeasureLink(t *testing.T) {
	ProbeGap, TTLGap = 0, 0
	t.Cleanup(func() { ProbeGap, TTLGap = 300*time.Millisecond, time.Second })
	subnet := netip.MustParsePrefix("192.168.10.0/24")
	server, hop := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("83.1.2.3")
	public := agentproto.LinkPublic.String()

	// The server by its name, public: the hop found toward it, then pinged; one ping lost; the median and longest
	f := &fakeLink{hop: hop, addrs: []netip.Addr{netip.MustParseAddr("2001:db8::1"), server}, lookupOK: true, lost: map[int]bool{5: true}}
	l := MeasureLink(t.Context(), f.env(), "wm.example.com", subnet)
	if !l.Valid() || l.Target != agentproto.LinkTargetServer || l.Hop != "83.1.2.3" || l.Answered != 9 || l.RTT != 7 || l.RTTMax != 11 ||
		l.DNS != agentproto.LinkOK || l.Request != agentproto.LinkOK || len(f.sent) != 1+agentproto.LinkProbes ||
		f.sent[0] != "203.0.113.10/2" || f.sent[1] != "83.1.2.3/ping" || len(f.looked) != 1 || f.looked[0] != "wm.example.com" {
		t.Fatalf("public: %+v %v", l, f.sent)
	}
	// Its name giving a private address, one in the subnet, CGNAT's, or no IPv4 one: toward the public address
	for _, a := range []string{"10.1.2.3", "192.168.10.5", "100.64.1.1", "127.0.0.1", ""} {
		f = &fakeLink{hop: hop, lookupOK: true}
		if a != "" {
			f.addrs = []netip.Addr{netip.MustParseAddr(a)}
		}
		if l = MeasureLink(t.Context(), f.env(), "wm.example.com", subnet); !l.Valid() || l.Target != agentproto.LinkTargetPublic ||
			l.DNS != agentproto.LinkOK || f.sent[0] != public+"/2" || l.Answered != agentproto.LinkProbes {
			t.Fatalf("%q: %+v %v", a, l, f.sent)
		}
	}
	// The server's public address reached within 2 hops (the site's own, forwarded to it), or its probes unanswered (a
	// firewall drops them): toward the public address
	f = &fakeLink{hop: hop, addrs: []netip.Addr{server}, lookupOK: true, near: server}
	if l = MeasureLink(t.Context(), f.env(), "wm.example.com", subnet); !l.Valid() || l.Target != agentproto.LinkTargetPublic ||
		l.Answered != agentproto.LinkProbes || f.sent[0] != "203.0.113.10/2" || f.sent[1] != public+"/2" {
		t.Fatalf("in the site: %+v %v", l, f.sent)
	}
	f = &fakeLink{hop: hop, addrs: []netip.Addr{server}, lookupOK: true, silent: server}
	if l = MeasureLink(t.Context(), f.env(), "wm.example.com", subnet); !l.Valid() || l.Target != agentproto.LinkTargetPublic ||
		l.Answered != agentproto.LinkProbes || len(f.sent) != HopTries+1+agentproto.LinkProbes || f.sent[HopTries] != public+"/2" {
		t.Fatalf("a firewall: %+v %v", l, f.sent)
	}
	// An address, no name: no lookup
	f = &fakeLink{hop: hop}
	if l = MeasureLink(t.Context(), f.env(), "203.0.113.10", subnet); !l.Valid() || l.Target != agentproto.LinkTargetServer ||
		l.DNS != agentproto.LinkNone || len(f.looked) != 0 || f.sent[0] != "203.0.113.10/2" {
		t.Fatalf("an address: %+v", l)
	}
	// A hop that answers no ping: probes with a TTL of 2 in their place
	f = &fakeLink{hop: hop, deaf: true, lost: map[int]bool{14: true}}
	if l = MeasureLink(t.Context(), f.env(), "203.0.113.10", subnet); !l.Valid() || l.Hop != "83.1.2.3" || l.Answered != 9 ||
		len(f.sent) != 1+2*agentproto.LinkProbes || f.sent[11] != "203.0.113.10/2" {
		t.Fatalf("deaf: %+v %v", l, f.sent)
	}
	// The lookup failing, nothing answering, the request failing: told so
	lost := map[int]bool{}
	for i := range 3 * agentproto.LinkProbes {
		lost[i+1] = true
	}
	f = &fakeLink{hop: hop, lost: lost, reqErr: errors.New("timeout")}
	if l = MeasureLink(t.Context(), f.env(), "wm.example.com", subnet); !l.Valid() || l.Target != agentproto.LinkTargetPublic ||
		l.DNS != agentproto.LinkFailed || l.DNSTime != 0 || l.Answered != 0 || l.Hop != "" || l.Request != agentproto.LinkFailed ||
		len(f.sent) != HopTries {
		t.Fatalf("down: %+v %v", l, f.sent)
	}
	// A hop answering from an address no hop has (link-local, "this network"): not found
	for _, a := range []string{"169.254.1.1", "0.1.2.3", "240.0.0.1"} {
		f = &fakeLink{hop: netip.MustParseAddr(a)}
		if l = MeasureLink(t.Context(), f.env(), "203.0.113.10", subnet); !l.Valid() || l.Answered != 0 || l.Hop != "" {
			t.Fatalf("%s: %+v", a, l)
		}
	}
	// Stopped: the pings left not sent, the request not made
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ProbeGap = 10 * time.Millisecond
	f = &fakeLink{hop: hop, cancel: cancel, cancelAt: 4}
	if l = MeasureLink(ctx, f.env(), "203.0.113.10", subnet); !l.Valid() || l.Answered != 3 || len(f.sent) != 4 || l.Request != agentproto.LinkFailed {
		t.Fatalf("stopped: %+v %v", l, f.sent)
	}
}
