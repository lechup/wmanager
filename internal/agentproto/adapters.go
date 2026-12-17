package agentproto

import (
	"net"
	"net/netip"
	"unicode/utf8"
)

// The computer's network adapters (v1.4, docs/v1.4.md "The common base"): each connected physical adapter, a cable's
// or Wi-Fi's (not a VPN's, a virtual machine's or a tunnel's), read by the agent from Windows (not by the payload:
// trial 43 found PowerShell's network cmdlets too slow as SYSTEM on a busy computer) and put into the inventory's
// now.adapters by its MAC address when the agent gives the report. The server tells the company's networks by them:
// an IPv4 subnet and its gateway's MAC address together.

// MaxInventory is the largest inventory report the server takes, in bytes: the agent gives none larger.
const MaxInventory = 1 << 20

// MaxAdapters is how many adapters a report gives at most.
const MaxAdapters = 16

// MaxAddresses is how many IPv4 addresses an adapter gives at most.
const MaxAddresses = 8

// Adapter kinds.
const (
	AdapterCable = "cable"
	AdapterWiFi  = "wifi"
)

// Adapter is one connected physical adapter, as now.adapters has it under the adapter's MAC address.
type Adapter struct {
	Kind string `json:"kind"` // AdapterCable or AdapterWiFi
	// IPv4 is its IPv4 addresses with their prefix lengths ("192.168.1.10/24")
	IPv4 []string `json:"ipv4"`
	// Gateway is its IPv4 default gateway ("" none), GatewayMAC the gateway's MAC address as the ARP table gives it
	// ("" not known)
	Gateway    string `json:"gateway,omitzero"`
	GatewayMAC string `json:"gateway_mac,omitzero"`
	DNSSuffix  string `json:"dns_suffix,omitzero"`
	// SSID is the Wi-Fi network's name ("" for a cable, or when Windows doesn't tell it: Windows 11 may hide it
	// without the location's consent)
	SSID string `json:"ssid,omitzero"`
}

// NormalMAC is a MAC address as the agent gives it (lower case, with colons), and whether it is one: 6 bytes, neither
// all zero nor a group's (multicast, broadcast).
func NormalMAC(s string) (string, bool) {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 || hw[0]&1 == 1 || string(hw) == "\x00\x00\x00\x00\x00\x00" {
		return "", false
	}
	return hw.String(), true
}

// Valid says whether an adapter is one the agent gives: a known kind, at most MaxAddresses IPv4 addresses with their
// prefix lengths, an IPv4 gateway, the gateway's MAC address as NormalMAC gives it, and names of at most 255 bytes of
// UTF-8 (an SSID 96: its 32 bytes, each not UTF-8 replaced by U+FFFD).
func (a Adapter) Valid() bool {
	if a.Kind != AdapterCable && a.Kind != AdapterWiFi || len(a.IPv4) > MaxAddresses {
		return false
	}
	for _, s := range a.IPv4 {
		if p, err := netip.ParsePrefix(s); err != nil || !p.Addr().Is4() {
			return false
		}
	}
	if a.Gateway != "" {
		if g, err := netip.ParseAddr(a.Gateway); err != nil || !g.Is4() {
			return false
		}
	}
	if m, ok := NormalMAC(a.GatewayMAC); a.GatewayMAC != "" && (!ok || m != a.GatewayMAC) {
		return false
	}
	return len(a.DNSSuffix) <= 255 && utf8.ValidString(a.DNSSuffix) && len(a.SSID) <= 96 && utf8.ValidString(a.SSID)
}
