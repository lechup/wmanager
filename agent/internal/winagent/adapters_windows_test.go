package winagent

import (
	"context"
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

// A monitoring's calls (v1.4, part 38a): a ping's round trip from an address, a gateway's MAC address from the ARP
// table and asked anew (its entry dropped first), and a check from an adapter's address, none from an address no
// adapter has.
func TestCheckCalls(t *testing.T) {
	loop := netip.MustParseAddr("127.0.0.1")
	rtt, ok := EchoFrom(loop, loop, time.Second)
	if !ok || rtt < 0 || rtt >= time.Second {
		t.Errorf("127.0.0.1: %v %v", rtt, ok)
	}
	if _, ok := EchoFrom(netip.IPv4Unspecified(), netip.MustParseAddr("192.0.2.1"), 300*time.Millisecond); ok {
		t.Error("an answer from 192.0.2.1")
	}
	adapters, err := ReadAdapters()
	if err != nil {
		t.Fatal(err)
	}
	for _, ad := range adapters {
		gw, err := netip.ParseAddr(ad.Gateway)
		if err != nil || ad.GatewayMAC == "" || len(ad.IPv4) == 0 {
			continue
		}
		p, err := netip.ParsePrefix(ad.IPv4[0])
		if err != nil {
			continue
		}
		cached, fresh := Resolve(p.Addr(), gw, false), Resolve(p.Addr(), gw, true)
		if cached != ad.GatewayMAC || fresh != ad.GatewayMAC {
			t.Errorf("the gateway %s: %q cached, %q fresh, not %s", gw, cached, fresh, ad.GatewayMAC)
		}
		rtt, ok := EchoFrom(p.Addr(), gw, 2*time.Second)
		t.Logf("the gateway %s from %s: %v %v", gw, p.Addr(), rtt, ok)
		if ok && (rtt < 0 || rtt >= 2*time.Second) {
			t.Errorf("the gateway's round trip %v", rtt)
		}
		break
	}
	ws := []agentproto.Watched{{ID: "3fba6824-e7fc-4543-a054-000000000001", Address: "192.0.2.1"}}
	if _, err := Check(context.Background(), netip.MustParseAddr("192.0.2.1"), ws); err == nil {
		t.Error("checked from an address no adapter has")
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is4() || p.Addr().IsLoopback() || i.Flags&net.FlagUp == 0 {
				continue
			}
			ws[0].Address = p.Addr().String() // the computer itself
			got, err := Check(context.Background(), p.Addr(), ws)
			if err != nil || len(got) != 1 || got[0].ID != ws[0].ID {
				t.Fatalf("%s: %v %+v", p.Addr(), err, got)
			}
			t.Logf("%s checked: %+v", p.Addr(), got[0])
			return
		}
	}
}
