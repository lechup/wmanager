package agentproto

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/lechup/wmanager/verify"
)

// The signed networks a computer is in now (v1.4, docs/v1.4.md "Which computer does the work"): an agent of level 5
// tells them in each poll, read from its adapters against its verified state's networks, with whether it is on a
// cable and the computer on mains power; nothing about other networks. The server picks a computer for a network's
// work among those whose last poll said they were in it.

// Now is what a poll tells of the networks: the state's networks the computer is in now (none: in none of them, or
// isolated), and whether the computer runs on mains power (said only with networks).
type Now struct {
	Networks []InNetwork
	Mains    bool
}

// InNetwork is a signed network the computer is in now: its id, and whether through a cable (else Wi-Fi only).
type InNetwork struct {
	ID    string `json:"id"`
	Cable bool   `json:"cable"`
}

// InNetworks is the state's networks the adapters are in now: an adapter with an IPv4 address in the network's subnet
// whose gateway answered with the network's MAC address. By the state's order, each once; through a cable when any
// such adapter is a cable's.
func InNetworks(nets []verify.Network, adapters map[string]Adapter) []InNetwork {
	out := []InNetwork{}
	for _, n := range nets {
		subnet, err := netip.ParsePrefix(n.Subnet)
		if err != nil {
			continue
		}
		in, cable := false, false
		for _, a := range adapters {
			if a.GatewayMAC == "" || a.GatewayMAC != n.GatewayMAC {
				continue
			}
			for _, s := range a.IPv4 {
				if p, err := netip.ParsePrefix(s); err == nil && subnet.Contains(p.Addr()) {
					in, cable = true, cable || a.Kind == AdapterCable
				}
			}
		}
		if in {
			out = append(out, InNetwork{ID: n.ID, Cable: cable})
		}
	}
	return out
}

// LocalIn is the computer's address in a network of the state: an adapter's IPv4 address in its subnet, the adapter's
// gateway answering with its MAC address (as InNetworks has it); a cable's first, then the lowest address.
func LocalIn(n verify.Network, adapters map[string]Adapter) (netip.Addr, bool) {
	subnet, err := netip.ParsePrefix(n.Subnet)
	if err != nil {
		return netip.Addr{}, false
	}
	var best netip.Addr
	bestCable := false
	for _, a := range adapters {
		if a.GatewayMAC == "" || a.GatewayMAC != n.GatewayMAC {
			continue
		}
		cable := a.Kind == AdapterCable
		for _, s := range a.IPv4 {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is4() || !subnet.Contains(p.Addr()) {
				continue
			}
			if !best.IsValid() || cable && !bestCable || cable == bestCable && p.Addr().Less(best) {
				best, bestCable = p.Addr(), cable
			}
		}
	}
	return best, best.IsValid()
}

// NetworksParam is the poll's networks=: each network's id with ":cable" or ":wifi", separated by commas ("" in none).
func NetworksParam(in []InNetwork) string {
	parts := make([]string, len(in))
	for i, n := range in {
		kind := AdapterWiFi
		if n.Cable {
			kind = AdapterCable
		}
		parts[i] = n.ID + ":" + kind
	}
	return strings.Join(parts, ",")
}

// ErrNetworksParam is a poll's networks= that doesn't read.
var ErrNetworksParam = errors.New("networks: each a network's id (a lower-case UUID) once, with :cable or :wifi")

// ParseNetworks reads a poll's networks= as NetworksParam writes it: at most verify.MaxNetworks, each id once.
func ParseNetworks(s string) ([]InNetwork, error) {
	out := []InNetwork{}
	if s == "" {
		return out, nil
	}
	parts := strings.Split(s, ",")
	if len(parts) > verify.MaxNetworks {
		return nil, ErrNetworksParam
	}
	seen := map[string]bool{}
	for _, p := range parts {
		id, kind, ok := strings.Cut(p, ":")
		if !ok || !verify.ValidNetworkID(id) || seen[id] || kind != AdapterCable && kind != AdapterWiFi {
			return nil, ErrNetworksParam
		}
		seen[id] = true
		out = append(out, InNetwork{ID: id, Cable: kind == AdapterCable})
	}
	return out, nil
}
