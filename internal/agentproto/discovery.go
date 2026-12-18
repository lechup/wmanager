package agentproto

import (
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A network's discovery (v1.4, docs/v1.4.md "16 Network discovery"): what a computer found in a signed network with
// `discovery`, given the server as the work's result. Each device by its MAC address, with its addresses, the names
// it gave (NetBIOS, mDNS, a UPnP description) and which of DiscoveryPorts took a connection. A device with a random
// MAC address (a phone's, a visitor's) is only counted: nothing is asked of it, and no name of it is kept.

// Limits of a discovery's result.
const (
	MaxDevices     = 4096 // devices one discovery gives at most (a subnet above /24 gives its ARP table's)
	MaxDeviceAddrs = 8    // IPv4 addresses of a device
	MaxDeviceNames = 8    // names of a device
	MaxFoundText   = 255  // bytes of a name, a maker's or a model's
)

// DiscoveryPorts are the ports a discovery tries on each device, a TCP connect each with nothing sent: a printer's
// (9100, 631), a computer's or a NAS's (445), a device's web page (80, 443), SSH (22) and remote desktop (3389).
var DiscoveryPorts = []int{9100, 631, 445, 80, 443, 22, 3389}

// Where a device's name came from.
const (
	NameNetBIOS = "netbios" // a NetBIOS node status's workstation or server name
	NameMDNS    = "mdns"    // an mDNS answer naming the address (a .local host name)
	NameSSDP    = "ssdp"    // a UPnP description's friendly name
)

// Discovery is a discovery's result in one network.
type Discovery struct {
	Devices []Found `json:"devices"`
	// Random is how many different random MAC addresses were seen: counted, not given
	Random int `json:"random"`
	// Swept says whether every address of the subnet was pinged (a /24 or smaller); else only the ARP table's
	// addresses were looked at
	Swept bool `json:"swept"`
}

// Found is one device a discovery found.
type Found struct {
	MAC   string      `json:"mac"`   // as NormalMAC gives it, never a random one
	IPv4  []string    `json:"ipv4"`  // its addresses in the network
	Names []FoundName `json:"names"` // the names it gave
	Ports []int       `json:"ports"` // those of DiscoveryPorts that took a connection
	// Maker and Model are what its UPnP description says ("" none)
	Maker string `json:"maker,omitzero"`
	Model string `json:"model,omitzero"`
}

// FoundName is a name a device gave, and how.
type FoundName struct {
	Source string `json:"source"` // NameNetBIOS, NameMDNS or NameSSDP
	Name   string `json:"name"`
}

// RandomMAC says whether a MAC address is a random one, as phones give on a Wi-Fi: locally administered (its second
// hex digit 2, 6, A or E).
func RandomMAC(mac string) bool {
	b, ok := hexByte(mac)
	return ok && b&0x02 != 0
}

func hexByte(mac string) (byte, bool) {
	if len(mac) < 2 {
		return 0, false
	}
	var b byte
	for _, c := range mac[:2] {
		b <<= 4
		switch {
		case c >= '0' && c <= '9':
			b |= byte(c - '0')
		case c >= 'a' && c <= 'f':
			b |= byte(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			b |= byte(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return b, true
}

// FoundText is a name, a maker or a model as a device gave it, as a discovery keeps it: valid UTF-8, no control or
// formatting character, spaces collapsed, at most MaxFoundText bytes ("" for nothing left).
func FoundText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "�"))
	s = strings.Join(strings.Fields(s), " ")
	for len(s) > MaxFoundText {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return strings.TrimSpace(s)
}

// Valid says whether a discovery's result is one the server takes for a network of that subnet: at most MaxDevices
// devices, each once by a MAC address as NormalMAC gives it (not a random one), its addresses in the subnet, its names
// and texts as FoundText keeps them, its ports among DiscoveryPorts, each once, in order.
func (d Discovery) Valid(subnet netip.Prefix) bool {
	if d.Devices == nil || len(d.Devices) > MaxDevices || d.Random < 0 || d.Random > 1<<20 || !subnet.Addr().Is4() {
		return false
	}
	macs := map[string]bool{}
	for _, f := range d.Devices {
		if m, ok := NormalMAC(f.MAC); !ok || m != f.MAC || RandomMAC(f.MAC) || macs[f.MAC] {
			return false
		}
		macs[f.MAC] = true
		if len(f.IPv4) == 0 || len(f.IPv4) > MaxDeviceAddrs || f.Names == nil || len(f.Names) > MaxDeviceNames || f.Ports == nil {
			return false
		}
		for _, s := range f.IPv4 {
			if a, err := netip.ParseAddr(s); err != nil || !a.Is4() || a.String() != s || !subnet.Contains(a) {
				return false
			}
		}
		for _, n := range f.Names {
			if n.Source != NameNetBIOS && n.Source != NameMDNS && n.Source != NameSSDP || n.Name == "" || FoundText(n.Name) != n.Name {
				return false
			}
		}
		if FoundText(f.Maker) != f.Maker || FoundText(f.Model) != f.Model || !slices.IsSorted(f.Ports) ||
			len(slices.Compact(slices.Clone(f.Ports))) != len(f.Ports) {
			return false
		}
		for _, p := range f.Ports {
			if !slices.Contains(DiscoveryPorts, p) {
				return false
			}
		}
	}
	return true
}

// A network's work (v1.4, docs/v1.4.md "Which computer does the work"): the server picks one computer of the state
// in a signed network now and hands it the work in its poll (Work); the computer does it only when its verified state
// lists the network with that work on and it is in the network then, and gives back the result, or why not
// (WorkResult).

// The kinds of a network's work.
const (
	WorkDiscovery = "discovery" // the network's devices (Discovery)
	WorkMonitor   = "monitor"   // the network's watched devices checked (Checks; v1.4, part 38)
)

// Why a computer doesn't do a network's work.
const (
	RefusedNotInState = "not_in_state" // its verified state doesn't list the network with that work on
	RefusedNotIn      = "not_in"       // it isn't in the network now
	RefusedIsolated   = "isolated"     // it is isolated
	RefusedTooSoon    = "too_soon"     // it did that work in that network less than its limit ago
	RefusedBusy       = "busy"         // it is doing another network's work
	RefusedFailed     = "failed"       // the work failed (Error says how)
)

// Work is a network's work handed to a computer: its place in the order (seq), its id, its kind and the network; a
// monitoring's, the devices to check.
type Work struct {
	Seq     int64     `json:"seq"`
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Network string    `json:"network"`
	Devices []Watched `json:"devices,omitzero"`
}

// WorkResult is what a computer gives back of a network's work: why it didn't do it (Refused, with an Error for
// RefusedFailed), or what it found (a discovery's devices, a monitoring's checks and its link's measurement: part 38c;
// none, an agent that can't measure it).
type WorkResult struct {
	Refused   string     `json:"refused,omitzero"`
	Error     string     `json:"error,omitzero"`
	Discovery *Discovery `json:"discovery,omitzero"`
	Checks    []Check    `json:"checks,omitzero"`
	Link      *Link      `json:"link,omitzero"`
}

// MaxWorkError is how long a failed work's error may be, in bytes.
const MaxWorkError = 500

// Valid says whether a work's result is one the server takes for that kind in a network of that subnet (a
// monitoring's: of the devices it asked, none the link only, with a valid link's measurement or none).
func (r WorkResult) Valid(kind string, subnet netip.Prefix, asked []Watched) bool {
	none := r.Discovery == nil && r.Checks == nil && r.Link == nil
	switch r.Refused {
	case "":
		switch kind {
		case WorkDiscovery:
			return r.Error == "" && r.Checks == nil && r.Link == nil && r.Discovery != nil && r.Discovery.Valid(subnet)
		case WorkMonitor:
			return r.Error == "" && r.Discovery == nil && (r.Checks != nil || len(asked) == 0) && ValidWatched(asked, subnet) &&
				validChecks(r.Checks, asked) && (r.Link == nil || r.Link.Valid()) && (len(asked) > 0 || r.Link != nil)
		}
	case RefusedNotInState, RefusedNotIn, RefusedIsolated, RefusedTooSoon, RefusedBusy:
		return r.Error == "" && none
	case RefusedFailed:
		return r.Error != "" && len(r.Error) <= MaxWorkError && utf8.ValidString(r.Error) && none
	}
	return false
}
