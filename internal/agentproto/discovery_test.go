package agentproto

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRandomMAC(t *testing.T) {
	for mac, want := range map[string]bool{"00:16:3e:00:00:01": false, "da:a1:19:00:00:04": true,
		"02:00:00:00:00:01": true, "06:00:00:00:00:01": true, "0A:00:00:00:00:01": true, "0e:00:00:00:00:01": true,
		"0c:00:00:00:00:01": false, "": false, "x": false, "zz:00:00:00:00:00": false} {
		if RandomMAC(mac) != want {
			t.Errorf("RandomMAC(%q)", mac)
		}
	}
}

// What a device gives is kept as valid UTF-8, without control or formatting characters, its spaces collapsed, cut
// on a character's boundary.
func TestFoundText(t *testing.T) {
	for in, want := range map[string]string{
		"  Office\tprinter \n":        "Office printer",
		"a\x00b\x07c":                 "a b c",
		"evil‮gnp.exe":                "evil gnp.exe", // a right-to-left override
		"zero​width":                  "zero width",
		"bad\xffbyte":                 "bad�byte",
		"Drukarka biurowa — piętro 2": "Drukarka biurowa — piętro 2",
		"  ":                          "",
	} {
		if got := FoundText(in); got != want {
			t.Errorf("FoundText(%q) = %q", in, got)
		}
	}
	long := FoundText(strings.Repeat("ż", 200))
	if len(long) > MaxFoundText || !utf8.ValidString(long) || FoundText(long) != long {
		t.Errorf("a long text: %d bytes, %q", len(long), long)
	}
}

// A result the server takes: each device once by its MAC address, its addresses in the subnet, its names and texts as
// FoundText keeps them, its ports fixed ones in order.
func TestDiscoveryValid(t *testing.T) {
	subnet := netip.MustParsePrefix("192.168.10.0/24")
	good := func() Discovery {
		return Discovery{Swept: true, Random: 2, Devices: []Found{
			{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.7"}, Ports: []int{631, 9100}, Maker: "Brother",
				Model: "HL-L2350DW", Names: []FoundName{{Source: NameNetBIOS, Name: "PRN"}, {Source: NameSSDP, Name: "Office"}}},
			{MAC: "00:16:3e:00:00:05", IPv4: []string{"192.168.10.9"}, Ports: []int{}, Names: []FoundName{}},
		}}
	}
	if !good().Valid(subnet) {
		t.Fatal("a good result refused")
	}
	if !(Discovery{Devices: []Found{}}).Valid(subnet) {
		t.Error("nothing found refused")
	}
	for name, spoil := range map[string]func(d *Discovery){
		"no devices list":    func(d *Discovery) { d.Devices = nil },
		"a negative count":   func(d *Discovery) { d.Random = -1 },
		"a MAC twice":        func(d *Discovery) { d.Devices[1].MAC = d.Devices[0].MAC },
		"a random MAC":       func(d *Discovery) { d.Devices[1].MAC = "da:a1:19:00:00:04" },
		"an upper-case MAC":  func(d *Discovery) { d.Devices[1].MAC = "00:16:3E:00:00:05" },
		"no address":         func(d *Discovery) { d.Devices[0].IPv4 = []string{} },
		"outside the subnet": func(d *Discovery) { d.Devices[0].IPv4 = []string{"10.0.0.7"} },
		"an IPv6 address":    func(d *Discovery) { d.Devices[0].IPv4 = []string{"fd00::7"} },
		"a padded address":   func(d *Discovery) { d.Devices[0].IPv4 = []string{"192.168.010.7"} },
		"too many addresses": func(d *Discovery) { d.Devices[0].IPv4 = slices.Repeat([]string{"192.168.10.7"}, MaxDeviceAddrs+1) },
		"a source unknown":   func(d *Discovery) { d.Devices[0].Names[0].Source = "llmnr" },
		"an empty name":      func(d *Discovery) { d.Devices[0].Names[0].Name = "" },
		"a control in name":  func(d *Discovery) { d.Devices[0].Names[0].Name = "PRN\x07" },
		"a control in model": func(d *Discovery) { d.Devices[0].Model = "x\ny" },
		"no names list":      func(d *Discovery) { d.Devices[1].Names = nil },
		"no ports list":      func(d *Discovery) { d.Devices[1].Ports = nil },
		"another port":       func(d *Discovery) { d.Devices[0].Ports = []int{25} },
		"ports out of order": func(d *Discovery) { d.Devices[0].Ports = []int{9100, 631} },
		"a port twice":       func(d *Discovery) { d.Devices[0].Ports = []int{631, 631} },
		"too many names": func(d *Discovery) {
			for range MaxDeviceNames {
				d.Devices[0].Names = append(d.Devices[0].Names, FoundName{Source: NameMDNS, Name: "x.local"})
			}
		},
	} {
		d := good()
		spoil(&d)
		if d.Valid(subnet) {
			t.Errorf("%s: taken", name)
		}
	}
	if good().Valid(netip.MustParsePrefix("fd00::/64")) {
		t.Error("an IPv6 subnet")
	}
	many := Discovery{Devices: make([]Found, MaxDevices+1)}
	if many.Valid(subnet) {
		t.Error("too many devices")
	}
}

// What a computer gives back of a network's work: a discovery valid for the subnet, or a refusal of a known kind (a
// failure with its error, at most MaxWorkError bytes); never both.
func TestWorkResultValid(t *testing.T) {
	subnet := netip.MustParsePrefix("192.168.10.0/24")
	found := &Discovery{Devices: []Found{}}
	for name, c := range map[string]struct {
		r    WorkResult
		kind string
		ok   bool
	}{
		"found":              {WorkResult{Discovery: found}, WorkDiscovery, true},
		"another kind":       {WorkResult{Discovery: found}, "snmp", false},
		"nothing":            {WorkResult{}, WorkDiscovery, false},
		"not valid":          {WorkResult{Discovery: &Discovery{}}, WorkDiscovery, false},
		"found, with error":  {WorkResult{Discovery: found, Error: "x"}, WorkDiscovery, false},
		"refused":            {WorkResult{Refused: RefusedTooSoon}, WorkDiscovery, true},
		"refused, with one":  {WorkResult{Refused: RefusedBusy, Discovery: found}, WorkDiscovery, false},
		"refused, why not":   {WorkResult{Refused: "bored"}, WorkDiscovery, false},
		"refused, an error":  {WorkResult{Refused: RefusedIsolated, Error: "x"}, WorkDiscovery, false},
		"failed":             {WorkResult{Refused: RefusedFailed, Error: "GetIpNetTable"}, WorkDiscovery, true},
		"failed, no error":   {WorkResult{Refused: RefusedFailed}, WorkDiscovery, false},
		"failed, long error": {WorkResult{Refused: RefusedFailed, Error: strings.Repeat("x", MaxWorkError+1)}, WorkDiscovery, false},
		"failed, not UTF-8":  {WorkResult{Refused: RefusedFailed, Error: "\xff"}, WorkDiscovery, false},
		"found, with checks": {WorkResult{Discovery: found, Checks: []Check{}}, WorkDiscovery, false},
		"refused, checks":    {WorkResult{Refused: RefusedBusy, Checks: []Check{}}, WorkMonitor, false},
	} {
		if c.r.Valid(c.kind, subnet, nil) != c.ok {
			t.Errorf("%s: not %v", name, c.ok)
		}
	}
}
