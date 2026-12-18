package discover

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// Each device is pinged, then its MAC address asked, and given back in the devices' order: answered with its round
// trip in milliseconds (MaxRTT at most), or not; with the MAC address that has its address, or none.
func TestCheck(t *testing.T) {
	ws := []agentproto.Watched{
		{ID: "3fba6824-e7fc-4543-a054-000000000001", Address: "192.168.10.20", MAC: "00:16:3e:00:00:20"},
		{ID: "3fba6824-e7fc-4543-a054-000000000002", Address: "192.168.10.21"},
		{ID: "3fba6824-e7fc-4543-a054-000000000003", Address: "192.168.10.22"},
		{ID: "3fba6824-e7fc-4543-a054-000000000004", Address: "192.168.10.23"},
	}
	var mu sync.Mutex
	var order []string
	var at, most atomic.Int32
	env := CheckEnv{
		Echo: func(to netip.Addr, timeout time.Duration) (time.Duration, bool) {
			if timeout != CheckWait {
				t.Errorf("waited %v", timeout)
			}
			n := at.Add(1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			time.Sleep(10 * time.Millisecond)
			at.Add(-1)
			mu.Lock()
			order = append(order, "echo "+to.String())
			mu.Unlock()
			switch to.String() {
			case "192.168.10.20":
				return 3*time.Millisecond + 600*time.Microsecond, true
			case "192.168.10.23":
				return time.Minute, true
			}
			return 0, false
		},
		Resolve: func(to netip.Addr, fresh bool) string {
			mu.Lock()
			order = append(order, "arp "+to.String())
			mu.Unlock()
			// Asked anew only for a device that didn't answer the ping
			if answered := to.String() == "192.168.10.20" || to.String() == "192.168.10.23"; fresh == answered {
				t.Errorf("%s: fresh %v", to, fresh)
			}
			switch to.String() {
			case "192.168.10.20":
				return "00:16:3e:00:00:20"
			case "192.168.10.21":
				return "00:16:3e:00:00:99" // a device that doesn't answer pings, there by ARP
			}
			return ""
		},
	}
	got, err := Check(context.Background(), env, ws)
	if err != nil {
		t.Fatal(err)
	}
	want := []agentproto.Check{
		{ID: ws[0].ID, Answered: true, RTT: 3, MAC: "00:16:3e:00:00:20"},
		{ID: ws[1].ID, MAC: "00:16:3e:00:00:99"},
		{ID: ws[2].ID},
		{ID: ws[3].ID, Answered: true, RTT: agentproto.MaxRTT},
	}
	if len(got) != len(want) {
		t.Fatalf("checks %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("check %d: %+v, not %+v", i, got[i], want[i])
		}
	}
	if !(agentproto.WorkResult{Checks: got}).Valid(agentproto.WorkMonitor, netip.MustParsePrefix("192.168.10.0/24"), ws) {
		t.Error("the checks aren't a valid result")
	}
	// Each device's ping before its ARP request
	for _, a := range []string{"192.168.10.20", "192.168.10.21", "192.168.10.22", "192.168.10.23"} {
		e, r := -1, -1
		for i, o := range order {
			switch o {
			case "echo " + a:
				e = i
			case "arp " + a:
				r = i
			}
		}
		if e < 0 || r < e {
			t.Errorf("%s: %v", a, order)
		}
	}
	// CheckAtOnce at most
	var many []agentproto.Watched
	for i := range 40 {
		many = append(many, agentproto.Watched{ID: ws[0].ID, Address: netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}).String()})
	}
	most.Store(0)
	if _, err := Check(context.Background(), env, many); err != nil {
		t.Fatal(err)
	}
	if m := most.Load(); m > CheckAtOnce || m < 2 {
		t.Errorf("%d checks at once", m)
	}
}

// Stopped (the agent stopping, its time up), it gives no checks: a device not checked isn't told down.
func TestCheckStopped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var ws []agentproto.Watched
	for i := range 30 {
		ws = append(ws, agentproto.Watched{ID: "3fba6824-e7fc-4543-a054-000000000001",
			Address: netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}).String()})
	}
	var n atomic.Int32
	env := CheckEnv{
		Echo: func(netip.Addr, time.Duration) (time.Duration, bool) {
			if n.Add(1) == 3 {
				cancel()
			}
			time.Sleep(5 * time.Millisecond)
			return time.Millisecond, true
		},
		Resolve: func(netip.Addr, bool) string { return "" },
	}
	got, err := Check(ctx, env, ws)
	if err == nil || got != nil {
		t.Fatalf("stopped: %v, %+v", err, got)
	}
	if int(n.Load()) >= len(ws) {
		t.Errorf("all %d pinged after the stop", n.Load())
	}
}
