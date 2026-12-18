package agentproto

import (
	"encoding/json/v2"
	"net/netip"
	"strings"
	"testing"
)

// SNMP's credentials as a secret holds them: v2c's community, v3's user with its authentication and privacy (or
// none); anything else, a member another version's, a short password, an unknown protocol refused.
func TestParseSNMPSecret(t *testing.T) {
	for value, want := range map[string]SNMPSecret{
		`{"version": "2c", "community": "office-ro"}`: {Version: "2c", Community: "office-ro"},
		`{"version": "3", "user": "wm", "auth": "sha256", "auth_pass": "12345678", "priv": "aes128", "priv_pass": "abcdefgh"}`: {
			Version: "3", User: "wm", Auth: "sha256", AuthPass: "12345678", Priv: "aes128", PrivPass: "abcdefgh"},
		`{"version": "3", "user": "wm", "auth": "sha1", "auth_pass": "12345678"}`: {Version: "3", User: "wm", Auth: "sha1", AuthPass: "12345678"},
		`{"version": "3", "user": "wm", "auth": "sha512", "auth_pass": "12345678", "priv": "aes256c", "priv_pass": "abcdefgh"}`: {
			Version: "3", User: "wm", Auth: "sha512", AuthPass: "12345678", Priv: "aes256c", PrivPass: "abcdefgh"},
	} {
		if got, err := ParseSNMPSecret([]byte(value)); err != nil || got != want {
			t.Errorf("%s: %+v %v", value, got, err)
		}
	}
	for _, value := range []string{
		``, `public`, `{}`, `{"version": "1", "community": "public"}`, `{"version": "2c"}`, `{"version": "2c", "community": ""}`,
		`{"version": "2c", "community": "a\u0007b"}`, `{"version": "2c", "community": "` + strings.Repeat("c", 256) + `"}`,
		`{"version": "2c", "community": "x", "user": "wm"}`, `{"version": "2c", "community": "x", "extra": 1}`,
		`{"version": "2c", "community": "x", "community": "y"}`,
		`{"version": "3", "user": "wm", "auth": "md5", "auth_pass": "12345678"}`,
		`{"version": "3", "user": "wm", "auth": "sha256", "auth_pass": "1234567"}`,
		`{"version": "3", "user": "wm", "auth_pass": "12345678"}`,
		`{"version": "3", "user": "", "auth": "sha256", "auth_pass": "12345678"}`,
		`{"version": "3", "user": "` + strings.Repeat("u", 33) + `", "auth": "sha256", "auth_pass": "12345678"}`,
		`{"version": "3", "user": "wm", "auth": "sha256", "auth_pass": "12345678", "priv": "des", "priv_pass": "abcdefgh"}`,
		`{"version": "3", "user": "wm", "auth": "sha256", "auth_pass": "12345678", "priv": "aes128"}`,
		`{"version": "3", "user": "wm", "auth": "sha256", "auth_pass": "12345678", "priv_pass": "abcdefgh"}`,
		`{"version": "3", "user": "wm", "auth": "sha256", "auth_pass": "12345678", "community": "x"}`,
	} {
		if s, err := ParseSNMPSecret([]byte(value)); err == nil {
			t.Errorf("%s taken: %+v", value, s)
		}
	}
}

// An SNMP read: a reason alone, or what was read within the limits.
func TestSNMPReadValid(t *testing.T) {
	read := SNMPRead{Uptime: 3600, Interfaces: []Interface{{Name: "eth0", Up: true}}, Supplies: []Supply{{Name: "Black Toner", Level: 7,
		Max: 100}, {Name: "Drum", Level: -3, Max: -2}}, Volumes: []Volume{{Name: "/volume1", Size: 4 << 40, Used: 1 << 40}}}
	for _, r := range []SNMPRead{{}, read, {Error: SNMPNoAnswer}, {Error: SNMPNotAllowed}, {Error: SNMPBadSecret},
		{Error: SNMPOtherDevice}, {Error: SNMPTooSoon}, {Error: SNMPRefused}, {Error: SNMPNoTime}} {
		if !r.Valid() {
			t.Errorf("%+v refused", r)
		}
	}
	many := func(n int) []Interface { return make([]Interface, n) }
	for _, r := range []SNMPRead{{Error: "lost"}, {Error: SNMPNoAnswer, Uptime: 1}, {Error: SNMPRefused, Interfaces: []Interface{}},
		{Uptime: -1}, {Interfaces: many(MaxInterfaces + 1)}, {Supplies: make([]Supply, MaxSupplies+1)}, {Volumes: make([]Volume, MaxVolumes+1)},
		{Interfaces: []Interface{{Name: "eth\x000"}}}, {Interfaces: []Interface{{Name: strings.Repeat("n", MaxSNMPName+1)}}},
		{Supplies: []Supply{{Name: "x", Level: -4}}}, {Supplies: []Supply{{Name: "x", Max: -3}}},
		{Volumes: []Volume{{Name: "x", Size: -1}}}, {Volumes: []Volume{{Name: "x", Used: -1}}}, {Volumes: []Volume{{Name: "\xff"}}},
		{Uptime: MaxUptime + 1}, {Supplies: []Supply{{Name: "x", Level: MaxSupplyValue + 1}}}, {Supplies: []Supply{{Name: "x", Max: MaxSupplyValue + 1}}},
		{Interfaces: []Interface{{Name: "eth0\u202e"}}}, {Interfaces: []Interface{{Name: "eth\u200b0"}}}, {Interfaces: []Interface{{Name: "a  b"}}},
		{Interfaces: []Interface{{Name: " eth0"}}}, {Interfaces: []Interface{{Name: "a\u2028b"}}}} {
		if r.Valid() {
			t.Errorf("%+v taken", r)
		}
	}
	if !(SNMPRead{Uptime: MaxUptime, Supplies: []Supply{{Name: "Toner", Level: MaxSupplyValue, Max: MaxSupplyValue}}}).Valid() {
		t.Error("the most refused")
	}
	if !(SNMPRead{Interfaces: many(MaxInterfaces)}).Valid() {
		t.Error("as many interfaces as may be: refused")
	}
}

// A device's text as a name: not UTF-8, control and formatting characters and other spaces as spaces, collapsed,
// trimmed, cut at a character.
func TestCleanSNMPName(t *testing.T) {
	for in, want := range map[string]string{
		"Black Toner Cartridge\x00": "Black Toner Cartridge",
		" eth0 \r\n":                "eth0",
		"Tonër\xffcyan":             "Tonër cyan",
		"Toner\u202eKCAB":           "Toner KCAB",
		"Black\u200b\u200bToner":    "Black Toner",
		"Port\u2028 1\t\t(up)":      "Port 1 (up)",
		"\u00a0eth0\u3000":          "eth0",
		strings.Repeat("ż", 100):    strings.Repeat("ż", MaxSNMPName/2),
		"":                          "",
	} {
		if got := CleanSNMPName([]byte(in)); got != want || !SNMPName(got) {
			t.Errorf("%q: %q, not %q", in, got, want)
		}
	}
}

// A monitoring names a secret for SNMP only with a device's MAC address; its checks give an SNMP read exactly for
// those, what was read only from the device's own MAC address.
func TestMonitorSNMPValid(t *testing.T) {
	subnet := netip.MustParsePrefix("192.168.10.0/24")
	printer := Watched{ID: "3fba6824-e7fc-4543-a054-000000000001", Address: "192.168.10.7", MAC: "00:80:77:12:34:56", SNMP: "SnmpPrinters"}
	nas := Watched{ID: "3fba6824-e7fc-4543-a054-000000000002", Address: "192.168.10.8"}
	if !ValidWatched([]Watched{printer, nas}, subnet) {
		t.Fatal("a printer read over SNMP refused")
	}
	for _, w := range []Watched{{ID: nas.ID, Address: nas.Address, SNMP: "SnmpNas"}, {ID: printer.ID, Address: printer.Address,
		MAC: printer.MAC, SNMP: "Snmp Printers"}} {
		if ValidWatched([]Watched{w}, subnet) {
			t.Errorf("%+v taken", w)
		}
	}
	asked := []Watched{printer, nas}
	read := &SNMPRead{Uptime: 60, Supplies: []Supply{{Name: "Black Toner", Level: 7, Max: 100}}}
	ok := []Check{{ID: printer.ID, Answered: true, MAC: printer.MAC, SNMP: read}, {ID: nas.ID}}
	if !(WorkResult{Checks: ok}).Valid(WorkMonitor, subnet, asked) {
		t.Fatal("a read refused")
	}
	for mac, reasons := range map[string][]string{
		"00:16:3e:99:00:01": {SNMPOtherDevice, SNMPNotAllowed}, "": {SNMPOtherDevice, SNMPNotAllowed},
		printer.MAC: {SNMPNotAllowed, SNMPBadSecret, SNMPTooSoon, SNMPNoAnswer, SNMPRefused, SNMPNoTime},
	} {
		for _, why := range reasons {
			cs := []Check{{ID: printer.ID, Answered: true, MAC: mac, SNMP: &SNMPRead{Error: why}}, {ID: nas.ID}}
			if !(WorkResult{Checks: cs}).Valid(WorkMonitor, subnet, asked) {
				t.Errorf("%s at %q refused", why, mac)
			}
		}
	}
	for mac, reasons := range map[string][]string{
		printer.MAC:         {SNMPOtherDevice},
		"00:16:3e:99:00:01": {SNMPBadSecret, SNMPTooSoon, SNMPNoAnswer, SNMPRefused, SNMPNoTime},
	} {
		for _, why := range reasons {
			cs := []Check{{ID: printer.ID, Answered: true, MAC: mac, SNMP: &SNMPRead{Error: why}}, {ID: nas.ID}}
			if (WorkResult{Checks: cs}).Valid(WorkMonitor, subnet, asked) {
				t.Errorf("%s at %q taken", why, mac)
			}
		}
	}
	for _, cs := range [][]Check{
		{{ID: printer.ID, Answered: true, MAC: printer.MAC}, {ID: nas.ID}},                                 // none read
		{{ID: printer.ID, Answered: true, MAC: printer.MAC, SNMP: read}, {ID: nas.ID, SNMP: &SNMPRead{}}},  // one not asked
		{{ID: printer.ID, Answered: true, MAC: "00:16:3e:99:00:01", SNMP: read}, {ID: nas.ID}},             // another's
		{{ID: printer.ID, Answered: true, MAC: printer.MAC, SNMP: &SNMPRead{Error: "lost"}}, {ID: nas.ID}}, // not valid
		{{ID: printer.ID, Answered: true, MAC: printer.MAC, SNMP: &SNMPRead{Uptime: -1}}, {ID: nas.ID}},    // not valid
	} {
		if (WorkResult{Checks: cs}).Valid(WorkMonitor, subnet, asked) {
			t.Errorf("%+v taken", cs)
		}
	}
	raw, err := json.Marshal(Check{ID: "a", Answered: true, MAC: printer.MAC, SNMP: &SNMPRead{Uptime: 60,
		Supplies: []Supply{{Name: "Toner", Level: -3, Max: 100}}}})
	if want := `{"id":"a","answered":true,"mac":"00:80:77:12:34:56","snmp":{"uptime_s":60,"supplies":[{"name":"Toner","level":-3,"max":100}]}}`; err != nil ||
		string(raw) != want {
		t.Errorf("%s, not %s", raw, want)
	}
	if raw, _ := json.Marshal(printer); string(raw) != `{"id":"3fba6824-e7fc-4543-a054-000000000001","address":"192.168.10.7","mac":"00:80:77:12:34:56","snmp":"SnmpPrinters"}` {
		t.Errorf("%s", raw)
	}
}
