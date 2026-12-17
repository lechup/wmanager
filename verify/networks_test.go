package verify_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/lechup/wmanager/verify"
)

// levelFive is a state with all of level 5: a network, a computer's MAC address, the wake action.
func levelFive(t *testing.T) verify.State {
	t.Helper()
	s := state(t, newCompany(t), 1)
	s.Secrets["SnmpPrinters"] = strings.Repeat("45", 32)
	s.Computers = append(s.Computers, verify.Computer{ID: strings.Repeat("ef", 32), Name: "LAPTOP-04", Groups: []string{"laptops"}})
	s.Computers[0].MAC = "00:16:3e:77:01:02"
	s.Networks = []verify.Network{{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Name: "Kraków, office", Site: "Kraków",
		Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01", Discovery: true, Wake: true, SNMP: []string{"SnmpPrinters"}}}
	s.Actions = []verify.Action{{Name: verify.WakeAction, Groups: []string{"office"}, RunAs: "system", Targets: []string{"office"},
		Params: []verify.ActionParam{{Name: verify.ParamComputer, Kind: verify.ParamComputer}}, PerHour: 10, Limit: 60}}
	return s
}

// The state's level 5 (v1.4): the networks, the computers' MAC addresses and the wake action, each checked; a state
// without them written as before, which an agent of v1.3 takes.
func TestStateNetworks(t *testing.T) {
	s := levelFive(t)
	raw := marshal(t, s)
	got, err := verify.ParseState(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !got.NeedsNetworksLevel() || got.Network(s.Networks[0].ID) == nil || got.Computers[0].MAC != "00:16:3e:77:01:02" {
		t.Fatalf("%+v", got)
	}
	if verify.StateLevel != verify.NetworksLevel || verify.NetworksLevel != 5 {
		t.Fatal("the level")
	}
	// None of it: none written out
	plain := state(t, newCompany(t), 1)
	if b := string(marshal(t, plain)); strings.Contains(b, `"networks"`) || strings.Contains(b, `"mac"`) ||
		strings.Contains(b, `"targets"`) || strings.Contains(b, `"kind"`) {
		t.Fatalf("a state without level 5: %s", b)
	}
	if p, _ := verify.ParseState(marshal(t, plain)); p.NeedsNetworksLevel() {
		t.Fatal("a plain state needs level 5")
	}
	// Written out, a member left out, or empty
	for name, edit := range map[string]func(string) string{
		"a network's member left out": func(b string) string { return strings.Replace(b, `"monitoring":false,`, ``, 1) },
		"an empty MAC address":        func(b string) string { return strings.Replace(b, `"mac":"00:16:3e:77:01:02"`, `"mac":""`, 1) },
		"no SNMP list":                func(b string) string { return strings.Replace(b, `,"snmp":["SnmpPrinters"]`, ``, 1) },
	} {
		b := edit(string(raw))
		if b == string(raw) {
			t.Fatalf("%s: not edited", name)
		}
		if _, err := verify.ParseState([]byte(b)); !errors.Is(err, verify.ErrStatement) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, edit := range map[string]func(s *verify.State){
		"an id not a UUID":            func(s *verify.State) { s.Networks[0].ID = "office-krakow" },
		"an id in upper case":         func(s *verify.State) { s.Networks[0].ID = strings.ToUpper(s.Networks[0].ID) },
		"a network twice":             func(s *verify.State) { s.Networks = append(s.Networks, s.Networks[0]) },
		"no site":                     func(s *verify.State) { s.Networks[0].Site = "" },
		"a name of 101 characters":    func(s *verify.State) { s.Networks[0].Name = strings.Repeat("x", 101) },
		"a name with a line break":    func(s *verify.State) { s.Networks[0].Name = "Kraków\noffice" },
		"a name with a bidi override": func(s *verify.State) { s.Networks[0].Name = "Kraków\u202eoffice" },
		"a site of spaces":            func(s *verify.State) { s.Networks[0].Site = "  " },
		"an empty list of networks":   func(s *verify.State) { s.Networks = []verify.Network{} },
		"overlapping subnets, one router": func(s *verify.State) {
			n := s.Networks[0]
			n.ID, n.Subnet = "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01", "192.168.0.0/16"
			s.Networks = append(s.Networks, n)
		},
		"a subnet not its address":        func(s *verify.State) { s.Networks[0].Subnet = "192.168.10.1/24" },
		"a /31":                           func(s *verify.State) { s.Networks[0].Subnet = "192.168.10.0/31" },
		"a /7":                            func(s *verify.State) { s.Networks[0].Subnet = "192.0.0.0/7" },
		"IPv6":                            func(s *verify.State) { s.Networks[0].Subnet = "fd00::/64" },
		"a router's MAC in upper case":    func(s *verify.State) { s.Networks[0].GatewayMAC = "00:16:3E:77:00:01" },
		"a broadcast router":              func(s *verify.State) { s.Networks[0].GatewayMAC = "ff:ff:ff:ff:ff:ff" },
		"an SNMP secret not in the state": func(s *verify.State) { s.Networks[0].SNMP = []string{"Other"} },
		"an SNMP secret twice":            func(s *verify.State) { s.Networks[0].SNMP = []string{"SnmpPrinters", "SnmpPrinters"} },
		"a computer's MAC with dashes":    func(s *verify.State) { s.Computers[0].MAC = "00-16-3e-77-01-02" },
		"wake with a script":              func(s *verify.State) { s.Actions[0].Script = "actions/wake.ps1" },
		"wake as the user":                func(s *verify.State) { s.Actions[0].RunAs = "user" },
		"wake without targets":            func(s *verify.State) { s.Actions[0].Targets = nil },
		"wake with a number": func(s *verify.State) {
			s.Actions[0].Params = []verify.ActionParam{{Name: "delay", Min: n(0), Max: n(5)}}
		},
		"wake's computer of no kind":  func(s *verify.State) { s.Actions[0].Params[0].Kind = "" },
		"a parameter of another kind": func(s *verify.State) { s.Actions[0].Params[0].Kind = "group" },
		"another action with targets": func(s *verify.State) {
			s.Actions = append(s.Actions, restartWith(s, func(a *verify.Action) { a.Targets = []string{"office"} }))
		},
		"another action naming a computer": func(s *verify.State) {
			s.Actions = append(s.Actions, restartWith(s, func(a *verify.Action) { a.Params[0].Kind = verify.ParamComputer }))
		},
	} {
		s := levelFive(t)
		edit(&s)
		if _, err := verify.ParseState(marshal(t, s)); !errors.Is(err, verify.ErrStatement) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Overlapping subnets behind two routers: two networks
	two := levelFive(t)
	other := two.Networks[0]
	other.ID, other.Subnet, other.GatewayMAC = "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01", "192.168.0.0/16", "00:16:3e:77:00:09"
	two.Networks = append(two.Networks, other)
	if _, err := verify.ParseState(marshal(t, two)); err != nil {
		t.Fatalf("the same subnet behind two routers: %v", err)
	}

	// Whom the wake action may wake: a computer of the state in its targets
	wake := got.Action(verify.WakeAction)
	if !got.MayTarget(wake, strings.Repeat("cd", 32)) || got.MayTarget(wake, strings.Repeat("ef", 32)) ||
		got.MayTarget(wake, strings.Repeat("01", 32)) {
		t.Error("the computers it may wake")
	}
	for given, ok := range map[string]bool{strings.Repeat("cd", 32): true, strings.Repeat("CD", 32): false, "OFFICE-03": false, "": false} {
		if err := wake.CheckParams(map[string]string{verify.ParamComputer: given}); (err == nil) != ok {
			t.Errorf("%q: %v", given, err)
		}
	}

	// A draft keeps them, and is checked as the state is
	d := verify.DraftOf(got)
	if len(d.Networks) != 1 || d.Check() != nil {
		t.Fatalf("the draft: %v", d.Check())
	}
	d.Networks[0].Subnet = "10.0.0.1/8"
	if err := d.Check(); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a draft's bad subnet: %v", err)
	}
	if f := (verify.StateDraft{Networks: []verify.Network{}, Actions: []verify.Action{{Name: "restart", Targets: []string{}}}}).Filled(); f.Networks != nil || f.Actions[0].Targets != nil {
		t.Fatalf("empty lists of level 5 written out: %+v", f)
	}
}

func restartWith(s *verify.State, edit func(a *verify.Action)) verify.Action {
	s.Files["actions/restart.ps1"] = strings.Repeat("ab", 32)
	a := verify.Action{Name: "restart", Script: "actions/restart.ps1", Groups: []string{"office"}, RunAs: "system",
		Params: []verify.ActionParam{{Name: "delay", Min: n(0), Max: n(240)}}, PerHour: 2, Limit: 120}
	edit(&a)
	return a
}

func n(v int64) *int64 { return &v }
