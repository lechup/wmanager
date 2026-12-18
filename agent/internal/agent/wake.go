package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/verify"
)

// The wake action (v1.4, requirement 17, docs/v1.4.md "17 Wake-on-LAN"): the agent's own code, not a script. The
// panel asks a computer of a signed network with waking on to wake another; the agent checks the target is one the
// action may wake (in its targets' groups, verify.State.MayTarget), takes its MAC address from the verified state (the
// server's word is never taken for it: the computer sends no packet the administrator didn't see when signing) and
// sends the magic packet to the broadcast address of each such network it is in now, from its address there, at once
// (it doesn't wait in the jobs' slots: what it checked of the computer stays so). Only a computer the state lists sends
// it, as only one does a network's work. A magic packet only wakes a computer; the action's runs an hour are this
// computer's, as any action's.

// The magic packet's port (UDP 9, discard) and how many times it is sent to each network (a packet lost on a busy
// network doesn't leave the computer asleep).
const (
	WakePort  = 9
	WakeTimes = 3
)

// wakeGap is the time between a network's packets.
var wakeGap = 100 * time.Millisecond

// wakeTo is what a wake's run sends: the target's name and MAC address, and from where to which broadcast address.
type wakeTo struct {
	name string
	mac  net.HardwareAddr
	from []wakeFrom
}

// wakeFrom is one of the state's networks with waking on that the computer is in: its name (as a person reads it),
// the computer's address there and the broadcast address of that address's prefix (the adapter's: the segment the
// computer is on, as the router gives it now).
type wakeFrom struct {
	network          string
	local, broadcast netip.Addr
}

// checkWake checks a wake's run against the verified state and the computer now: where it sends, or why not.
func (a *Agent) checkWake(st *verify.State, act *verify.Action, params map[string]string) (*wakeTo, string) {
	target := params[verify.ParamComputer] // (CheckParams checked it is a computer's id)
	if !st.ViewOf(a.Identity.Computer).Listed {
		return nil, "a computer the state held doesn't list (only enrolled) wakes none"
	}
	if target == a.Identity.Computer {
		return nil, "a computer doesn't wake itself"
	}
	if !st.MayTarget(act, target) {
		return nil, "the computer to wake isn't one the action may wake (its targets' groups)"
	}
	i := slices.IndexFunc(st.Computers, func(c verify.Computer) bool { return c.ID == target })
	if i < 0 { // (MayTarget says it is listed)
		return nil, "the state held doesn't list the computer to wake"
	}
	c := st.Computers[i]
	mac, err := net.ParseMAC(c.MAC)
	if c.MAC == "" || err != nil {
		return nil, "the state held has no MAC address of the computer to wake (no cable adapter seen)"
	}
	if isolated, err := a.isolated(); err != nil || isolated { // isolation that can't be read: as isolated
		return nil, "an isolated computer wakes none"
	}
	if a.ReadAdapters == nil {
		return nil, "this agent can't read its network adapters"
	}
	adapters, err := a.ReadAdapters()
	if err != nil {
		return nil, "couldn't read the network adapters: " + err.Error()
	}
	w := &wakeTo{name: c.Name, mac: mac}
	for _, n := range st.Networks {
		if !n.Wake {
			continue
		}
		subnet, err := netip.ParsePrefix(n.Subnet)
		local, ok := agentproto.LocalIn(n, adapters)
		if err != nil || !ok {
			continue
		}
		w.from = append(w.from, wakeFrom{network: shownNetwork(n), local: local, broadcast: Broadcast(onLink(local, subnet, adapters))})
	}
	if len(w.from) == 0 {
		return nil, "the computer is in none of the state's networks where waking is on"
	}
	return w, ""
}

// shownNetwork is a network's name as a person reads it: its name, else its subnet.
func shownNetwork(n verify.Network) string {
	if n.Name != "" {
		return n.Name
	}
	return n.Subnet
}

// onLink is the prefix of an adapter's address (its on-link prefix, as the adapter has it now), or the signed subnet
// when no adapter gives one of /8 to /30.
func onLink(local netip.Addr, subnet netip.Prefix, adapters map[string]agentproto.Adapter) netip.Prefix {
	for _, ad := range adapters {
		for _, s := range ad.IPv4 {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr() == local && p.Bits() >= 8 && p.Bits() <= 30 {
				return p
			}
		}
	}
	return subnet
}

// Broadcast is an IPv4 subnet's broadcast address (its last).
func Broadcast(subnet netip.Prefix) netip.Addr {
	b := subnet.Masked().Addr().As4()
	for i := subnet.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

// MagicPacket is the magic packet that wakes the computer of the MAC address: 6 bytes 0xff, then the address 16
// times.
func MagicPacket(mac net.HardwareAddr) []byte {
	p := make([]byte, 0, 6+16*len(mac))
	p = append(p, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	for range 16 {
		p = append(p, mac...)
	}
	return p
}

// SendWake sends the packet WakeTimes times from the local address to the address and port, from a socket bound to
// that address and not connected (a reply of the network's, an ICMP message, doesn't fail the next send; a datagram
// socket of Go may send to a broadcast address: it sets SO_BROADCAST); how many went, and why the rest didn't.
func SendWake(ctx context.Context, local netip.Addr, to netip.AddrPort, packet []byte) (int, error) {
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		return 0, err
	}
	defer c.Close()
	for i := range WakeTimes {
		if i > 0 {
			sleep(ctx, wakeGap)
		}
		if err := ctx.Err(); err != nil {
			return i, err
		}
		if _, err := c.WriteToUDPAddrPort(packet, to); err != nil {
			return i, err
		}
	}
	return WakeTimes, nil
}

// wake sends a wake's magic packets, telling the run's output what it sent: its exit code 0 when any packet went,
// else why none did.
func (a *Agent) wake(ctx context.Context, w *wakeTo, out func(string)) (*int, error) {
	send := a.SendWake
	if send == nil {
		send = SendWake
	}
	packet := MagicPacket(w.mac)
	var errs []error
	sent := false
	for _, f := range w.from {
		to := netip.AddrPortFrom(f.broadcast, WakePort)
		n, err := send(ctx, f.local, to, packet)
		if n > 0 {
			sent = true
			times := fmt.Sprintf("%d times", n)
			if n < WakeTimes {
				times = fmt.Sprintf("%d of %d times", n, WakeTimes)
			}
			out(fmt.Sprintf("Sent the magic packet for %s (%s) in %s, from %s to %s, %s.\n", w.name, w.mac, f.network,
				f.local, to, times))
		}
		if err != nil {
			out(fmt.Sprintf("Couldn't send the magic packet in %s (%s): %v\n", f.network, to, err))
			errs = append(errs, err)
		}
	}
	if !sent {
		return nil, fmt.Errorf("no magic packet sent: %w", errors.Join(errs...))
	}
	code := 0
	return &code, nil
}
