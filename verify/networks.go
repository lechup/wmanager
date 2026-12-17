package verify

import (
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// The state's level 5 (v1.4, docs/v1.4.md "The common base: the company's networks" and "17 Wake-on-LAN"): the
// company's networks an administrator gave a site, each with the work done there; each computer's cable adapter's
// MAC address; and the action that wakes a computer, the agent's own code, with the groups whose computers it may
// wake. An agent before v1.4 parses a state strictly and refuses one with any of them, so a state is given them only
// once every computer of the company takes NetworksLevel.

// NetworksLevel is the level a computer must take for a state with networks, a computer's MAC address or the wake
// action (v1.4).
const NetworksLevel = 5

// Network is one of the company's networks, as the state lists it: only there, and only the work turned on, does a
// computer do network work (discovery, monitoring, waking), when it is in that network (its subnet behind that router).
type Network struct {
	ID         string `json:"id"`          // the server's id of it (a UUID, in lower case)
	Name       string `json:"name"`        // as an administrator named it ("" none)
	Site       string `json:"site"`        // its site's name, as a person reads it
	Subnet     string `json:"subnet"`      // "192.168.10.0/24": IPv4, a /8 to a /30, as its network's address
	GatewayMAC string `json:"gateway_mac"` // "aa:bb:cc:dd:ee:ff", as NormalMAC gives it
	Discovery  bool   `json:"discovery"`
	Monitoring bool   `json:"monitoring"`
	Wake       bool   `json:"wake"`
	// SNMP are the secrets an SNMP device's credentials there may come from, by name (each a line of JSON)
	SNMP []string `json:"snmp"`
}

// The bounds of the networks a state may list.
const (
	MaxNetworks    = 200
	maxNetworkSNMP = 10
)

// WakeAction is the action that wakes a computer (v1.4, requirement 17): the agent's own code, not a script; its
// groups the computers that may send the magic packet, its targets the groups whose computers may be woken, its one
// parameter (ParamComputer) the computer to wake.
const WakeAction = "wake"

// ParamComputer is the kind of an action's parameter that is a computer of the state, by its id, in one of the
// action's targets (v1.4).
const ParamComputer = "computer"

var networkID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidNetworkID says whether an id is a network's as a state writes it: the server's UUID, in lower case.
func ValidNetworkID(id string) bool { return networkID.MatchString(id) }

// NormalMAC is a MAC address as wmanager writes it (lower case, with colons), and whether it is one: 6 bytes,
// neither all zero nor a group's (multicast, broadcast).
func NormalMAC(s string) (string, bool) {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 || hw[0]&1 == 1 || string(hw) == "\x00\x00\x00\x00\x00\x00" {
		return "", false
	}
	return hw.String(), true
}

// checkMAC checks a MAC address is one written as NormalMAC writes it.
func checkMAC(what, s string) error {
	if m, ok := NormalMAC(s); !ok || m != s {
		return bad("state: %s: a MAC address in lower case with colons", what)
	}
	return nil
}

// CheckSubnet checks a network's subnet: IPv4, a /8 to a /30, written as its network's address.
func CheckSubnet(s string) error {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 || p.Masked() != p || p.String() != s {
		return bad("state: a network's subnet %q isn't an IPv4 /8 to /30 written as its address", clip(s))
	}
	return nil
}

// checkNetworks checks the state's networks: each id once, a name ("" none) and a site as statements take names
// (CheckName), subnets behind one router that don't overlap (a computer is in one network there), and SNMP's secrets
// among the state's. An empty list isn't written out (a state an agent of v1.3 takes has none).
func checkNetworks(s *State) error {
	if s.Networks != nil && len(s.Networks) == 0 {
		return bad("state: networks empty: left out when there are none")
	}
	if len(s.Networks) > MaxNetworks {
		return bad("state: more than %d networks", MaxNetworks)
	}
	ids, behind := map[string]bool{}, map[string][]netip.Prefix{}
	for _, n := range s.Networks {
		if !networkID.MatchString(n.ID) || ids[n.ID] {
			return bad("state: a network's id %q bad or twice", clip(n.ID))
		}
		ids[n.ID] = true
		if n.Name != "" {
			if err := checkName("state: network "+n.ID+": name", n.Name); err != nil {
				return err
			}
		}
		if err := checkName("state: network "+n.ID+": site (a network without one is never the company's)", n.Site); err != nil {
			return err
		}
		if err := CheckSubnet(n.Subnet); err != nil {
			return err
		}
		if err := checkMAC("network "+n.ID+": gateway_mac", n.GatewayMAC); err != nil {
			return err
		}
		p := netip.MustParsePrefix(n.Subnet)
		for _, q := range behind[n.GatewayMAC] {
			if p.Overlaps(q) {
				return bad("state: networks %s and %s behind %s overlap", q, p, n.GatewayMAC)
			}
		}
		behind[n.GatewayMAC] = append(behind[n.GatewayMAC], p)
		if len(n.SNMP) > maxNetworkSNMP {
			return bad("state: network %s: more than %d SNMP secrets", n.ID, maxNetworkSNMP)
		}
		for i, name := range n.SNMP {
			if _, ok := s.Secrets[name]; !ok || slices.Contains(n.SNMP[:i], name) {
				return bad("state: network %s: SNMP secret %q not among the secrets, or twice", n.ID, clip(name))
			}
		}
	}
	return nil
}

// Network is the state's network of the id, nil for none.
func (s *State) Network(id string) *Network {
	for i := range s.Networks {
		if s.Networks[i].ID == id {
			return &s.Networks[i]
		}
	}
	return nil
}

// NeedsNetworksLevel says whether the state has anything of level 5 (NetworksLevel): a network, a computer's MAC
// address, or an action with targets or a computer's parameter.
func (s *State) NeedsNetworksLevel() bool {
	return len(s.Networks) > 0 || slices.ContainsFunc(s.Computers, func(c Computer) bool { return c.MAC != "" }) ||
		slices.ContainsFunc(s.Actions, func(a Action) bool {
			return len(a.Targets) > 0 || slices.ContainsFunc(a.Params, func(p ActionParam) bool { return p.Kind != "" })
		})
}

// MayTarget says whether the action may be run on the computer of the id: it is the state's, in one of the action's
// targets (by its groups, the state's default ones first, as ViewOf gives them).
func (s *State) MayTarget(a *Action, computerID string) bool {
	v := s.ViewOf(computerID)
	return v.Listed && slices.ContainsFunc(a.Targets, func(g string) bool {
		return slices.ContainsFunc(v.Groups, func(h string) bool { return strings.EqualFold(g, h) })
	})
}
