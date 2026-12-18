package discover

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// A network's monitoring's checks (v1.4, docs/v1.4.md "38 Network devices and the internet link"): each watched
// device pinged at the address the server gave, then the MAC address that has that address there: the ARP table's
// when the ping was answered (the echo went to that MAC address), else asked anew by ARP (a table's entry may be an
// old one: a device gone, or another having its address). Nothing else is sent to a device: SNMP comes with part
// 38b, only to the MAC address the server knows.

// CheckEnv is what a monitoring's checks need of the computer.
type CheckEnv struct {
	// Echo sends one ICMP echo, saying whether it was answered within the time given, and in how long
	Echo func(to netip.Addr, timeout time.Duration) (time.Duration, bool)
	// Resolve is the MAC address that has the address on the network's link, as agentproto.NormalMAC gives it ("" when
	// nothing answers): the ARP table's, or, fresh, asked anew by ARP (the table's entry dropped first)
	Resolve func(to netip.Addr, fresh bool) string
}

// The checks' pace.
const (
	// CheckWait is how long a check waits for a ping's answer
	CheckWait = 2 * time.Second
	// CheckAtOnce is how many devices are checked at once at most
	CheckAtOnce = 8
)

// Check checks a monitoring's devices, valid ones (agentproto.ValidWatched): each pinged, then its MAC address asked,
// CheckAtOnce at a time; its checks in the devices' order. Stopped by ctx, it gives none: a device not checked isn't
// to be told down.
func Check(ctx context.Context, env CheckEnv, ws []agentproto.Watched) ([]agentproto.Check, error) {
	out := make([]agentproto.Check, len(ws))
	slots := make(chan struct{}, CheckAtOnce)
	var wg sync.WaitGroup
	for i, w := range ws {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return nil, ctx.Err()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			c := agentproto.Check{ID: w.ID}
			a, err := netip.ParseAddr(w.Address)
			if err != nil {
				out[i] = c
				return
			}
			if rtt, ok := env.Echo(a, CheckWait); ok {
				c.Answered = true
				c.RTT = int(min(max(rtt, 0), agentproto.MaxRTT*time.Millisecond) / time.Millisecond)
			}
			if ctx.Err() == nil {
				c.MAC = env.Resolve(a, !c.Answered)
			}
			out[i] = c
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
