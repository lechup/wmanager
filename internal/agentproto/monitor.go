package agentproto

import (
	"net/netip"
	"regexp"

	"github.com/lechup/wmanager/verify"
)

// A network's monitoring (v1.4, docs/v1.4.md "38 Network devices and the internet link"): every few minutes the server
// hands a computer of the state in a signed network with `monitoring` the network's watched devices (WorkMonitor). The
// computer pings each at the address the server gives and asks by ARP which MAC address has it there, and gives back
// for each whether it answered, in how long, and that MAC address. The server tells from it whether the device is up,
// whether another device took its address, and, for one added by hand, its MAC address. With part 38b, it names for a
// device the secret its SNMP credentials are in, and the computer reads the device over SNMP too (snmp.go). With part
// 38c, it measures the network's internet link too, with devices to check or none (link.go).

// MaxWatched is how many watched devices a network may have: each is checked in each of its monitoring's work.
const MaxWatched = 100

// MaxRTT is the longest round trip a check gives, in milliseconds.
const MaxRTT = 10000

// Watched is a watched device as a monitoring's work names it: the server's id of it, its address in the network,
// its MAC address as known ("" not yet: one added by hand by its address), and the secret to read it over SNMP with
// ("" none this time; only with its MAC address known).
type Watched struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	MAC     string `json:"mac,omitzero"`
	SNMP    string `json:"snmp,omitzero"`
}

// Check is a watched device's check: whether it answered the ping and in how many milliseconds, the MAC address
// that has its address in the computer's ARP table after it ("" none: nothing answered the ARP request), and, when
// the work named a secret for it, what was read over SNMP or why nothing.
type Check struct {
	ID       string    `json:"id"`
	Answered bool      `json:"answered"`
	RTT      int       `json:"rtt_ms,omitzero"`
	MAC      string    `json:"mac,omitzero"`
	SNMP     *SNMPRead `json:"snmp,omitzero"`
}

var watchedID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidWatched says whether a monitoring's devices are ones a computer checks in a network of that subnet: none (the
// link measured only: part 38c), MaxWatched at most, each with the server's id (a UUID in lower case) and an address of
// a host of the subnet (not its network's address or, but in a /31 or /32, its broadcast address), each id and address
// once, a MAC address as NormalMAC gives it or none, and a secret's name for SNMP only with a MAC address.
func ValidWatched(ws []Watched, subnet netip.Prefix) bool {
	if len(ws) > MaxWatched || !subnet.Addr().Is4() || subnet != subnet.Masked() {
		return false
	}
	ids, addrs := map[string]bool{}, map[netip.Addr]bool{}
	for _, w := range ws {
		a, err := netip.ParseAddr(w.Address)
		if !watchedID.MatchString(w.ID) || ids[w.ID] || err != nil || !a.Is4() || a.String() != w.Address ||
			!subnet.Contains(a) || addrs[a] || !host(a, subnet) {
			return false
		}
		if w.MAC != "" {
			if m, ok := NormalMAC(w.MAC); !ok || m != w.MAC {
				return false
			}
		}
		if w.SNMP != "" && (w.MAC == "" || verify.CheckSecretName(w.SNMP) != nil) {
			return false
		}
		ids[w.ID], addrs[a] = true, true
	}
	return true
}

// host says whether an address of a subnet is one a host may have there: not the network's own address or its
// broadcast address (a /31's and a /32's are all hosts').
func host(a netip.Addr, subnet netip.Prefix) bool {
	if subnet.Bits() >= 31 {
		return true
	}
	b := a.As4()
	n := subnet.Masked().Addr().As4()
	host := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	base := uint32(n[0])<<24 | uint32(n[1])<<16 | uint32(n[2])<<8 | uint32(n[3])
	last := base | (1<<(32-subnet.Bits()) - 1)
	return host != base && host != last
}

// validChecks says whether a monitoring's checks are of the devices it named, in their order, each a round trip
// within MaxRTT only when answered, a MAC address as NormalMAC gives it or none, and an SNMP read exactly for a
// device the work named a secret for, valid: SNMPOtherDevice only for another MAC address, SNMPNotAllowed for any,
// anything else (read, sent, or about to be) only for the device's own.
func validChecks(cs []Check, asked []Watched) bool {
	if len(cs) != len(asked) {
		return false
	}
	for i, c := range cs {
		if c.ID != asked[i].ID || c.RTT < 0 || c.RTT > MaxRTT || !c.Answered && c.RTT != 0 {
			return false
		}
		if c.MAC != "" {
			if m, ok := NormalMAC(c.MAC); !ok || m != c.MAC {
				return false
			}
		}
		if (c.SNMP != nil) != (asked[i].SNMP != "") || c.SNMP != nil && !c.SNMP.Valid() {
			return false
		}
		if c.SNMP != nil && c.SNMP.Error != SNMPNotAllowed && (c.SNMP.Error == SNMPOtherDevice) != (c.MAC != asked[i].MAC) {
			return false
		}
	}
	return true
}
