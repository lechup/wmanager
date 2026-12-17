// Package discover is the agent's discovery of a network's devices (v1.4, docs/v1.4.md "16 Network discovery"): the
// subnet pinged (up to a /24), the ARP table read, then of each device found its names (a NetBIOS node status, an
// mDNS answer naming its address, SSDP and the UPnP description it points to) and the fixed ports (a TCP connect
// each, nothing sent). At most Rate addresses a second in all: each address gets all its queries at one tick. Never
// SNMP: a new device is a stranger's until an administrator knows it. A device with a random MAC address (a phone's,
// a visitor's) is counted, nothing asked of it.
//
// The platform's calls (an ICMP echo, the ARP table) come from winagent; the rest is the standard library's and
// golang.org/x/net's, everything a device answers read as untrusted (bounds checked, sizes capped).
package discover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// Env is what a discovery needs of the computer.
type Env struct {
	// Local is the computer's address in the network (its adapter's), Iface that adapter: the multicast queries (mDNS,
	// SSDP) go out there only, none without it
	Local netip.Addr
	Iface *net.Interface
	// Ping sends one ICMP echo, saying whether it was answered within the time given (nil: no sweep, the ARP table
	// only)
	Ping func(to netip.Addr, timeout time.Duration) bool
	// Neighbours is the computer's ARP table (of the network's adapter): each IPv4 address's MAC address, as
	// agentproto.NormalMAC gives it
	Neighbours func() (map[netip.Addr]string, error)

	// The tests' only: where the queries go (zero: the protocols' own), how fast (zero: Rate, nil: a ticker's), the
	// connects (nil: TCP)
	netbiosPort int
	mdnsTo      netip.AddrPort
	ssdpTo      netip.AddrPort
	rate        int
	ticks       <-chan time.Time
	dial        func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
}

// The protocols' own addresses, and the waits.
var (
	mdnsGroup = netip.MustParseAddrPort("224.0.0.251:5353")
	ssdpGroup = netip.MustParseAddrPort("239.255.255.250:1900")
)

const (
	netbiosPort = 137
	// Rate is how many addresses a second a discovery pings, or asks and connects to, at most
	Rate        = 50
	pingWait    = 800 * time.Millisecond
	netbiosWait = 1500 * time.Millisecond // after the last query
	mdnsWait    = 2500 * time.Millisecond // after the last query
	ssdpWait    = 2500 * time.Millisecond // M-SEARCH's MX is 2: within Windows' 3 seconds for answers to a multicast
	connectWait = 700 * time.Millisecond
	fetchWait   = 2 * time.Second
	maxFetch    = 64 << 10
)

// Errors of a discovery.
var (
	ErrSubnet       = errors.New("discover: not an IPv4 subnet of /8 to /30")
	ErrNoNeighbours = errors.New("discover: the ARP table can't be read")
)

// Run discovers the devices of the network of that subnet the computer is in (at env.Local).
func Run(ctx context.Context, env Env, subnet netip.Prefix) (agentproto.Discovery, error) {
	out := agentproto.Discovery{Devices: []agentproto.Found{}}
	if !subnet.IsValid() || !subnet.Addr().Is4() || subnet.Bits() < 8 || subnet.Bits() > 30 {
		return out, ErrSubnet
	}
	subnet = subnet.Masked()
	if env.Neighbours == nil {
		return out, ErrNoNeighbours
	}
	out.Swept = subnet.Bits() >= 24 && env.Ping != nil
	pace := newPacer(env)
	defer pace.stop()
	first, last := hosts(subnet)
	if out.Swept { // Windows computers don't answer a ping by default, but they answer the ARP it takes
		var wg sync.WaitGroup
		for a := first; a.IsValid() && a.Compare(last) <= 0; a = a.Next() {
			if a == env.Local {
				continue
			}
			if pace.wait(ctx) != nil {
				break
			}
			wg.Go(func() { env.Ping(a, pingWait) })
		}
		wg.Wait()
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	table, err := env.Neighbours()
	if err != nil {
		return out, errors.Join(ErrNoNeighbours, err)
	}
	// The devices, by MAC address: each address of the subnet's hosts but the computer's own
	byMAC := map[string][]netip.Addr{}
	random := map[string]bool{}
	for a, mac := range table {
		m, ok := agentproto.NormalMAC(mac)
		if !ok || !a.Is4() || a.Compare(first) < 0 || a.Compare(last) > 0 || a == env.Local {
			continue
		}
		if agentproto.RandomMAC(m) {
			random[m] = true
			continue
		}
		byMAC[m] = append(byMAC[m], a)
	}
	out.Random = len(random)
	macs := make([]string, 0, len(byMAC))
	for m, addrs := range byMAC {
		slices.SortFunc(addrs, netip.Addr.Compare)
		byMAC[m] = addrs[:min(len(addrs), agentproto.MaxDeviceAddrs)]
		macs = append(macs, m)
	}
	slices.SortFunc(macs, func(x, y string) int { return byMAC[x][0].Compare(byMAC[y][0]) })
	macs = macs[:min(len(macs), agentproto.MaxDevices)]
	addrs := make([]netip.Addr, 0, len(macs)) // each device's first address, which it is asked at
	firstOf := map[netip.Addr]netip.Addr{}    // each address of a device: its first
	for _, m := range macs {
		addrs = append(addrs, byMAC[m][0])
		for _, a := range byMAC[m] {
			firstOf[a] = byMAC[m][0]
		}
	}

	// What each device says: SSDP's one M-SEARCH, then each device's NetBIOS and mDNS queries and its ports at one
	// tick of the pace; then the descriptions SSDP's answers point to, one a tick, at most 8 at once
	var nb, md *asking
	nbNames, mdNames := map[netip.Addr][]string{}, map[netip.Addr][]string{}
	locs := map[netip.Addr]string{}
	var ss *asking
	if len(addrs) > 0 {
		nb = ask(ctx, env, netip.AddrPort{}, 0, func(from netip.Addr, b []byte) { // from the address asked only
			if first, ok := firstOf[from]; ok && first == from && nbNames[from] == nil {
				nbNames[from] = nodeStatus(b)
			}
		})
		md = ask(ctx, env, mdnsTo(env), 255, func(from netip.Addr, b []byte) { // a device's own: none names another
			for a, name := range ptrAnswers(b) {
				if first, ok := firstOf[from]; ok && firstOf[a] == first && len(mdNames[a]) < 3 && !slices.Contains(mdNames[a], name) {
					mdNames[a] = append(mdNames[a], name)
				}
			}
		})
		ss = ssdp(ctx, env, firstOf, locs)
	}
	opened := &openPorts{at: map[netip.Addr][]int{}}
	for _, a := range addrs {
		if pace.wait(ctx) != nil {
			break
		}
		nb.netbios(env, a)
		md.mdns(a)
		opened.try(ctx, env, a)
	}
	nb.finish(netbiosWait)
	md.finish(mdnsWait)
	ss.finish(ssdpWait)
	opened.wg.Wait()
	described := map[netip.Addr]upnp{}
	var mu sync.Mutex
	var fetches sync.WaitGroup
	busy := make(chan struct{}, 8)
	for _, first := range addrs { // in the devices' order
		loc := locs[first]
		if loc == "" {
			continue
		}
		if pace.wait(ctx) != nil {
			break
		}
		busy <- struct{}{}
		fetches.Go(func() {
			defer func() { <-busy }()
			if u, ok := description(ctx, env, loc); ok {
				mu.Lock()
				described[first] = u
				mu.Unlock()
			}
		})
	}
	fetches.Wait()

	for _, m := range macs {
		a := byMAC[m][0]
		f := agentproto.Found{MAC: m, IPv4: []string{}, Names: []agentproto.FoundName{}, Ports: opened.at[a]}
		for _, x := range byMAC[m] {
			f.IPv4 = append(f.IPv4, x.String())
		}
		add := func(source string, most int, names ...string) {
			for _, n := range names {
				n = agentproto.FoundText(n)
				if n != "" && most > 0 && len(f.Names) < agentproto.MaxDeviceNames &&
					!slices.ContainsFunc(f.Names, func(x agentproto.FoundName) bool { return x.Source == source && x.Name == n }) {
					f.Names = append(f.Names, agentproto.FoundName{Source: source, Name: n})
					most--
				}
			}
		}
		add(agentproto.NameNetBIOS, 3, nbNames[a]...)
		add(agentproto.NameMDNS, 3, mdNames[a]...)
		if u, ok := described[a]; ok {
			add(agentproto.NameSSDP, 1, u.Name)
			f.Maker, f.Model = agentproto.FoundText(u.Maker), agentproto.FoundText(u.Model)
		}
		if f.Ports == nil {
			f.Ports = []int{}
		}
		slices.Sort(f.Ports)
		out.Devices = append(out.Devices, f)
	}
	return out, ctx.Err()
}

// hosts is the first and the last host address of an IPv4 subnet of /8 to /30 (without its network and broadcast
// addresses).
func hosts(p netip.Prefix) (first, last netip.Addr) {
	b := p.Addr().As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	size := uint32(1) << (32 - p.Bits())
	at := func(v uint32) netip.Addr {
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	return at(n + 1), at(n + size - 2)
}

// pacer lets through one address at a time, at most Rate a second.
type pacer struct {
	c <-chan time.Time
	t *time.Ticker
}

func newPacer(env Env) *pacer {
	if env.ticks != nil {
		return &pacer{c: env.ticks}
	}
	rate := Rate
	if env.rate > 0 {
		rate = env.rate
	}
	t := time.NewTicker(time.Second / time.Duration(rate))
	return &pacer{c: t.C, t: t}
}

func (p *pacer) wait(ctx context.Context) error {
	select {
	case <-p.c:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *pacer) stop() {
	if p.t != nil {
		p.t.Stop()
	}
}

// openPorts is the ports of agentproto.DiscoveryPorts each address took a connection on: a TCP connect, nothing sent,
// closed with a reset (no TIME_WAIT left of a large network).
type openPorts struct {
	mu sync.Mutex
	at map[netip.Addr][]int
	wg sync.WaitGroup
}

func (o *openPorts) try(ctx context.Context, env Env, a netip.Addr) {
	dial := env.dial
	if dial == nil {
		dial = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			d := net.Dialer{Timeout: connectWait}
			if env.Local.IsValid() {
				d.LocalAddr = &net.TCPAddr{IP: env.Local.AsSlice()}
			}
			return d.DialContext(ctx, "tcp4", to.String())
		}
	}
	for _, p := range agentproto.DiscoveryPorts {
		o.wg.Go(func() {
			cctx, cancel := context.WithTimeout(ctx, connectWait)
			defer cancel()
			c, err := dial(cctx, netip.AddrPortFrom(a, uint16(p)))
			if err != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				tc.SetLinger(0)
			}
			c.Close()
			o.mu.Lock()
			o.at[a] = append(o.at[a], p)
			o.mu.Unlock()
		})
	}
}
