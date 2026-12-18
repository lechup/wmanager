package agentproto

import (
	"encoding/json/v2"
	"fmt"
	"net/netip"
	"testing"
)

// A monitoring's devices: none (its link only, part 38c), MaxWatched at most, each by the server's id at a host's
// address of the subnet, with its MAC address as NormalMAC gives it or none; each id and address once.
func TestValidWatched(t *testing.T) {
	subnet := netip.MustParsePrefix("192.168.10.0/24")
	id := func(i int) string { return fmt.Sprintf("3fba6824-e7fc-4543-a054-%012x", i) }
	good := func() []Watched {
		return []Watched{{ID: id(1), Address: "192.168.10.20", MAC: "00:16:3e:00:00:20"}, {ID: id(2), Address: "192.168.10.21"}}
	}
	if !ValidWatched(good(), subnet) || !ValidWatched(nil, subnet) {
		t.Fatal("good devices refused")
	}
	for name, change := range map[string]func(ws []Watched) []Watched{
		"an id not a UUID":      func(ws []Watched) []Watched { ws[0].ID = "printer"; return ws },
		"an id in upper case":   func(ws []Watched) []Watched { ws[0].ID = "3FBA6824-E7FC-4543-A054-000000000001"; return ws },
		"an id twice":           func(ws []Watched) []Watched { ws[1].ID = ws[0].ID; return ws },
		"an address twice":      func(ws []Watched) []Watched { ws[1].Address = ws[0].Address; return ws },
		"outside the subnet":    func(ws []Watched) []Watched { ws[0].Address = "192.168.11.20"; return ws },
		"the network's address": func(ws []Watched) []Watched { ws[0].Address = "192.168.10.0"; return ws },
		"its broadcast":         func(ws []Watched) []Watched { ws[0].Address = "192.168.10.255"; return ws },
		"IPv6":                  func(ws []Watched) []Watched { ws[0].Address = "fd00::20"; return ws },
		"IPv4 in IPv6":          func(ws []Watched) []Watched { ws[0].Address = "::ffff:192.168.10.20"; return ws },
		"not an address":        func(ws []Watched) []Watched { ws[0].Address = "printer.local"; return ws },
		"a MAC in upper case":   func(ws []Watched) []Watched { ws[0].MAC = "00:16:3E:00:00:20"; return ws },
		"a group's MAC":         func(ws []Watched) []Watched { ws[0].MAC = "01:00:5e:00:00:fb"; return ws },
		"not a MAC":             func(ws []Watched) []Watched { ws[0].MAC = "printer"; return ws },
		"too many": func(ws []Watched) []Watched {
			ws = nil
			for i := range MaxWatched + 1 {
				ws = append(ws, Watched{ID: id(i), Address: fmt.Sprintf("192.168.10.%d", i+1)})
			}
			return ws
		},
	} {
		if ValidWatched(change(good()), subnet) {
			t.Errorf("%s: taken", name)
		}
	}
	if ValidWatched(good(), netip.MustParsePrefix("192.168.10.1/24")) {
		t.Error("taken in a subnet that isn't its network's address")
	}
	// A /31's and a /32's addresses are all hosts'
	if !ValidWatched([]Watched{{ID: id(1), Address: "10.0.0.0"}, {ID: id(2), Address: "10.0.0.1"}}, netip.MustParsePrefix("10.0.0.0/31")) {
		t.Error("a /31's addresses refused")
	}
	var full []Watched
	for i := range MaxWatched {
		full = append(full, Watched{ID: id(i), Address: fmt.Sprintf("192.168.10.%d", i+1)})
	}
	if !ValidWatched(full, subnet) {
		t.Error("MaxWatched devices refused")
	}
}

// A monitoring's result: a check of each device asked, in their order, a round trip only when answered and within
// MaxRTT, a MAC address as NormalMAC gives it or none; never with a discovery or an error.
func TestMonitorResultValid(t *testing.T) {
	subnet := netip.MustParsePrefix("192.168.10.0/24")
	asked := []Watched{{ID: "3fba6824-e7fc-4543-a054-000000000001", Address: "192.168.10.20"},
		{ID: "3fba6824-e7fc-4543-a054-000000000002", Address: "192.168.10.21", MAC: "00:16:3e:00:00:21"}}
	good := func() []Check {
		return []Check{{ID: asked[0].ID, Answered: true, RTT: 3, MAC: "00:16:3e:00:00:20"}, {ID: asked[1].ID}}
	}
	if !(WorkResult{Checks: good()}).Valid(WorkMonitor, subnet, asked) {
		t.Fatal("good checks refused")
	}
	if !(WorkResult{Refused: RefusedTooSoon}).Valid(WorkMonitor, subnet, asked) {
		t.Fatal("a refusal refused")
	}
	for name, r := range map[string]WorkResult{
		"none":              {},
		"no checks":         {Checks: []Check{}},
		"one missing":       {Checks: good()[:1]},
		"one more":          {Checks: append(good(), Check{ID: "3fba6824-e7fc-4543-a054-000000000003"})},
		"out of order":      {Checks: []Check{good()[1], good()[0]}},
		"a time unanswered": {Checks: func() []Check { c := good(); c[1].RTT = 4; return c }()},
		"a time below 0":    {Checks: func() []Check { c := good(); c[0].RTT = -1; return c }()},
		"too long a time":   {Checks: func() []Check { c := good(); c[0].RTT = MaxRTT + 1; return c }()},
		"a MAC upper case":  {Checks: func() []Check { c := good(); c[0].MAC = "00:16:3E:00:00:20"; return c }()},
		"not a MAC":         {Checks: func() []Check { c := good(); c[0].MAC = "x"; return c }()},
		"with an error":     {Checks: good(), Error: "x"},
		"with a discovery":  {Checks: good(), Discovery: &Discovery{Devices: []Found{}}},
		"a discovery only":  {Discovery: &Discovery{Devices: []Found{}}},
	} {
		if r.Valid(WorkMonitor, subnet, asked) {
			t.Errorf("%s: taken", name)
		}
	}
	if (WorkResult{Checks: good()}).Valid(WorkDiscovery, subnet, asked) {
		t.Error("checks taken for a discovery")
	}
	// Only against the devices asked, valid for the subnet: none asked takes none, with the link's measurement only
	if (WorkResult{Checks: []Check{}}).Valid(WorkMonitor, subnet, nil) {
		t.Error("no checks taken against no devices, without the link")
	}
	link := &Link{Target: LinkTargetServer, Sent: LinkProbes, DNS: LinkNone, Request: LinkOK}
	if !(WorkResult{Link: link}).Valid(WorkMonitor, subnet, nil) || !(WorkResult{Checks: good(), Link: link}).Valid(WorkMonitor, subnet, asked) {
		t.Error("the link refused")
	}
	if (WorkResult{Checks: good(), Link: &Link{}}).Valid(WorkMonitor, subnet, asked) ||
		(WorkResult{Link: link}).Valid(WorkMonitor, subnet, asked) ||
		(WorkResult{Discovery: &Discovery{Devices: []Found{}}, Link: link}).Valid(WorkDiscovery, subnet, nil) ||
		(WorkResult{Refused: RefusedBusy, Link: link}).Valid(WorkMonitor, subnet, nil) {
		t.Error("a link not valid, without the checks asked, with a discovery or a refusal taken")
	}
	if (WorkResult{Checks: good()}).Valid(WorkMonitor, netip.MustParsePrefix("10.0.0.0/24"), asked) {
		t.Error("checks taken against devices outside the subnet")
	}
}

// The monitoring on the wire: the work's devices, the checks' fields left out when empty (an answer under a
// millisecond has no rtt_ms), and a refusal without checks; a discovery's work as before.
func TestMonitorJSON(t *testing.T) {
	var w Work
	if err := json.Unmarshal([]byte(`{"seq": 42, "id": "11111111-2222-4333-8444-000000000001", "kind": "monitor",
		"network": "3fba6824-e7fc-4543-a054-3f16f66d0167", "devices": [{"id": "3fba6824-e7fc-4543-a054-000000000001",
		"address": "192.168.10.7", "mac": "00:80:77:12:34:56"}, {"id": "3fba6824-e7fc-4543-a054-000000000002",
		"address": "192.168.10.8"}]}`), &w); err != nil {
		t.Fatal(err)
	}
	if w.Kind != WorkMonitor || len(w.Devices) != 2 || w.Devices[0].MAC != "00:80:77:12:34:56" || w.Devices[1].MAC != "" ||
		!ValidWatched(w.Devices, netip.MustParsePrefix("192.168.10.0/24")) {
		t.Fatalf("%+v", w)
	}
	for want, v := range map[string]any{
		`{"checks":[{"id":"a","answered":true,"mac":"00:80:77:12:34:56"},{"id":"b","answered":true,"rtt_ms":12},{"id":"c","answered":false}]}`: WorkResult{
			Checks: []Check{{ID: "a", Answered: true, MAC: "00:80:77:12:34:56"}, {ID: "b", Answered: true, RTT: 12}, {ID: "c"}}},
		`{"refused":"busy"}`: WorkResult{Refused: RefusedBusy},
		`{"seq":1,"id":"x","kind":"discovery","network":"n"}`: Work{Seq: 1, ID: "x", Kind: WorkDiscovery, Network: "n"},
	} {
		raw, err := json.Marshal(v)
		if err != nil || string(raw) != want {
			t.Errorf("%s, not %s (%v)", raw, want, err)
		}
	}
}
