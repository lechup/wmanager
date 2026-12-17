package winagent

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// The adapters this Windows has, as the agent gives them: each one's MAC address and values as the server takes them.
func TestReadAdapters(t *testing.T) {
	got, err := ReadAdapters()
	if err != nil {
		t.Fatal(err)
	}
	for mac, a := range got {
		if m, ok := agentproto.NormalMAC(mac); !ok || m != mac || !a.Valid() {
			t.Errorf("%s: %+v", mac, a)
		}
		t.Logf("%s: %+v", mac, a)
	}
}

// The computer's power reads (a CI runner, a virtual machine: on mains).
func TestOnMains(t *testing.T) {
	mains, err := OnMains()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("on mains: %v", mains)
}

// A discovery's calls: the loopback answers a ping, the ARP table reads, an adapter's part of it only; no adapter has
// a documentation address.
func TestDiscoveryCalls(t *testing.T) {
	if !Ping(netip.MustParseAddr("127.0.0.1"), time.Second) {
		t.Error("no answer from 127.0.0.1")
	}
	if Ping(netip.MustParseAddr("192.0.2.1"), 300*time.Millisecond) {
		t.Error("an answer from 192.0.2.1")
	}
	table, err := Neighbours(0)
	if err != nil {
		t.Fatal(err)
	}
	for a, mac := range table {
		if m, ok := agentproto.NormalMAC(mac); !ok || m != mac || !a.Is4() {
			t.Errorf("%s: %s", a, mac)
		}
	}
	t.Logf("%d neighbours", len(table))
	if _, ok := DiscoveryEnv(netip.MustParseAddr("192.0.2.1")); ok {
		t.Error("an adapter at 192.0.2.1")
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is4() || p.Addr().IsLoopback() || i.Flags&net.FlagUp == 0 {
				continue
			}
			env, ok := DiscoveryEnv(p.Addr())
			if !ok || env.Iface.Index != i.Index || env.Local != p.Addr() {
				t.Fatalf("%s: %v %+v", p.Addr(), ok, env)
			}
			mine, err := env.Neighbours()
			if err != nil || len(mine) > len(table) {
				t.Fatalf("%s's ARP table: %v, %d of %d", i.Name, err, len(mine), len(table))
			}
			t.Logf("%s (%s): %d neighbours", i.Name, p.Addr(), len(mine))
			return
		}
	}
}
