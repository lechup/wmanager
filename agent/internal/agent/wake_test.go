package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The wake action (v1.4, part 17): the agent's own code, sending the magic packet for a computer of the action's
// targets, by the MAC address the verified state has, to the broadcast address of each signed network with waking on
// that the computer is in (its adapter's prefix's), from its address there, 3 times; refused for a computer not of its
// targets, itself, one without a MAC address, by a computer the state doesn't list, with a parameter more, when
// isolated (or that can't be read) or in no such network, none of them counted as a run; done when any packet went,
// failed when none did; past the hour's runs refused.
func TestWake(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	desk := enrolled(t, acme).Identity.Computer
	bare := enrolled(t, acme).Identity.Computer // (listed without a MAC address)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	a.Runner = &fakeRunner{}
	// (the office's DHCP gives a /23 now: its segment's broadcast address is the /23's)
	cable := agentproto.Adapter{Kind: agentproto.AdapterCable, IPv4: []string{"192.168.10.23/23"}, GatewayMAC: "00:16:3e:77:00:01"}
	adapters := map[string]agentproto.Adapter{"00:16:3e:00:00:02": cable, "00:16:3e:00:00:03": {Kind: agentproto.AdapterWiFi,
		IPv4: []string{"10.20.0.9/16"}, GatewayMAC: "00:16:3e:77:00:02"}}
	var isolated bool
	var isoErr error
	var mu sync.Mutex
	adaptersNow := func() map[string]agentproto.Adapter { mu.Lock(); defer mu.Unlock(); return adapters }
	a.ReadAdapters = func() (map[string]agentproto.Adapter, error) { return adaptersNow(), nil }
	a.Isolated = func() (bool, error) { mu.Lock(); defer mu.Unlock(); return isolated, isoErr }
	type sent struct {
		local  string
		to     string
		packet []byte
	}
	var sends []sent
	var failing map[string]int // the broadcast addresses whose sends fail, after how many packets
	a.SendWake = func(_ context.Context, local netip.Addr, to netip.AddrPort, packet []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		sends = append(sends, sent{local.String(), to.String(), packet})
		if n, ok := failing[to.Addr().String()]; ok {
			return n, errors.New("no route")
		}
		return WakeTimes, nil
	}
	sendsNow := func() []sent { mu.Lock(); defer mu.Unlock(); return slices.Clone(sends) }

	now := srv.Now().Truncate(time.Second)
	wake := verify.Action{Name: verify.WakeAction, Groups: []string{"office"}, Targets: []string{"desks"}, RunAs: "system",
		Params: []verify.ActionParam{{Name: verify.ParamComputer, Kind: verify.ParamComputer}}, PerHour: 4, Limit: 60}
	office := verify.Network{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Name: "Office", Site: "HQ", Subnet: "192.168.10.0/24",
		GatewayMAC: "00:16:3e:77:00:01", Wake: true, SNMP: []string{}}
	hall := verify.Network{ID: "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01", Site: "HQ", Subnet: "10.20.0.0/16",
		GatewayMAC: "00:16:3e:77:00:02", SNMP: []string{}} // waking off
	submit := func(serial int64, listed bool, nets ...verify.Network) {
		t.Helper()
		computers := []verify.Computer{{ID: desk, Name: "DESK-07", Groups: []string{"desks"}, MAC: "00:16:3e:00:00:42"},
			{ID: bare, Name: "DESK-08", Groups: []string{"desks"}}}
		if listed {
			computers = append(computers, verify.Computer{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}})
		}
		raw, _ := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: now.Add(time.Duration(serial) * time.Second),
			Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: serial, Server: srv.URL, Release: strings.Repeat("ab", 32),
			Settings: verify.DefaultSettings(), Computers: computers, DefaultNew: []string{"office"},
			Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}},
			Secrets: map[string]string{}, Actions: []verify.Action{wake}, Networks: nets})
		st, _ := acme.key.SignStatement(raw, softkey.Options{})
		srv.SubmitState(acme.admin, acme.id, st)
		if _, err := a.Step(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Apply(ctx); err != nil {
			t.Fatal(err)
		}
	}
	submit(1, true, office, hall)
	me := []string{a.Identity.Computer}
	ids := 0
	direct := func(params map[string]string) string { // a request handed by a hacked server: refused
		t.Helper()
		ids++
		act, _, _, why := a.checkAction(client.ActionDelivery{ID: fmt.Sprintf("%032x", ids), Action: verify.WakeAction, Params: params})
		if act != nil {
			t.Fatalf("%v taken", params)
		}
		return why
	}
	run := func(target string) servertest.Run {
		t.Helper()
		id, err := srv.StartAction(acme.admin, acme.id, verify.WakeAction, me, map[string]string{verify.ParamComputer: target})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Step(ctx); err != nil {
			t.Fatal(err)
		}
		a.jobsState().wg.Wait()
		return srv.ActionRun(acme.id, id, a.Identity.Computer)
	}

	// Sent in the office (waking on there), from its address there, to its broadcast address, the state's MAC address
	r := run(desk)
	if r.Status != "done" || r.ExitCode == nil || *r.ExitCode != 0 ||
		r.Output != "Sent the magic packet for DESK-07 (00:16:3e:00:00:42) in Office, from 192.168.10.23 to 192.168.11.255:9, 3 times.\n" {
		t.Fatalf("the wake's run: %+v", r)
	}
	mac, _ := net.ParseMAC("00:16:3e:00:00:42")
	if s := sendsNow(); len(s) != 1 || s[0].local != "192.168.10.23" || s[0].to != "192.168.11.255:9" || !bytes.Equal(s[0].packet, MagicPacket(mac)) {
		t.Fatalf("sent: %+v", s)
	}

	// Refused, nothing sent: a parameter more (the server can't give a MAC address); by a computer the state doesn't
	// list (only enrolled, in its groups by default_new); itself, one not of its targets' groups, one without a MAC
	// address, isolated (or that can't be read), in no network with waking on
	if why := direct(map[string]string{verify.ParamComputer: desk, "mac": "00:16:3e:00:00:99"}); !strings.Contains(why, "takes 1 parameters") {
		t.Fatalf("a parameter more: %s", why)
	}
	submit(2, false, office, hall)
	if why := direct(map[string]string{verify.ParamComputer: desk}); !strings.Contains(why, "only enrolled") {
		t.Fatalf("not listed: %s", why)
	}
	submit(3, true, office, hall)
	// (itself, one not of its targets: the server refuses them too, a hacked one hands them)
	if why := direct(map[string]string{verify.ParamComputer: a.Identity.Computer}); !strings.Contains(why, "doesn't wake itself") {
		t.Fatalf("itself: %s", why)
	}
	if why := direct(map[string]string{verify.ParamComputer: strings.Repeat("e", 64)}); !strings.Contains(why, "isn't one the action may wake") {
		t.Fatalf("not of its targets: %s", why)
	}
	for _, c := range []struct {
		target, why string
		before      func()
	}{
		{bare, "no MAC address", nil},
		{desk, "isolated", func() { isolated = true }},
		{desk, "isolated", func() { isolated, isoErr = false, errors.New("no firewall") }},
		{desk, "in none of the state's networks", func() { isoErr = nil; delete(adapters, "00:16:3e:00:00:02") }},
	} {
		if c.before != nil {
			mu.Lock()
			c.before()
			mu.Unlock()
		}
		if r := run(c.target); r.Status != "refused" || !strings.Contains(r.Reason, c.why) {
			t.Fatalf("%s: %+v", c.why, r)
		}
	}
	if s := sendsNow(); len(s) != 1 {
		t.Fatalf("sent when refused: %+v", s)
	}

	// In two networks with waking on: sent in each; one failing, still done (said); one cut short after a packet,
	// done (it went); none going, failed
	mu.Lock()
	adapters["00:16:3e:00:00:02"] = cable
	mu.Unlock()
	hall.Wake = true
	submit(4, true, office, hall)
	mu.Lock()
	failing = map[string]int{"10.20.255.255": 0}
	mu.Unlock()
	if r := run(desk); r.Status != "done" || !strings.Contains(r.Output, "in Office") ||
		!strings.Contains(r.Output, "Couldn't send the magic packet in 10.20.0.0/16 (10.20.255.255:9): no route") {
		t.Fatalf("one failing: %+v", r)
	}
	mu.Lock()
	failing["192.168.11.255"] = 1
	mu.Unlock()
	if r := run(desk); r.Status != "done" || !strings.Contains(r.Output, "to 192.168.11.255:9, 1 of 3 times.") {
		t.Fatalf("cut short: %+v", r)
	}
	mu.Lock()
	failing["192.168.11.255"] = 0
	mu.Unlock()
	if r := run(desk); r.Status != "failed" || !strings.Contains(r.Reason, "no magic packet sent") {
		t.Fatalf("none going: %+v", r)
	}
	if s := sendsNow(); len(s) != 7 {
		t.Fatalf("sends: %d", len(s))
	}
	// Its 4 runs this hour (the refusals not counted): a fifth refused
	if why := direct(map[string]string{verify.ParamComputer: desk}); !strings.Contains(why, "its limit") {
		t.Fatalf("a fifth: %s", why)
	}
	var kept jobsKept
	if err := read(a.Dir, JobsFile, &kept); err != nil || len(kept.Actions.Runs[verify.WakeAction]) != 4 {
		t.Fatalf("runs kept: %v %v", kept.Actions.Runs, err)
	}
}

// A subnet's broadcast address; the magic packet; sending it (to a listener on the loopback, as a broadcast address
// can't be tested here) 3 times from the address given.
func TestWakePacket(t *testing.T) {
	for in, want := range map[string]string{"192.168.10.0/24": "192.168.10.255", "10.20.0.0/16": "10.20.255.255",
		"172.16.4.0/22": "172.16.7.255", "192.168.1.8/30": "192.168.1.11", "10.0.0.0/8": "10.255.255.255"} {
		if got := Broadcast(netip.MustParsePrefix(in)).String(); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	mac, _ := net.ParseMAC("00:16:3e:00:00:42")
	p := MagicPacket(mac)
	if len(p) != 102 || !bytes.Equal(p[:6], bytes.Repeat([]byte{0xff}, 6)) || !bytes.Equal(p[6:], bytes.Repeat(mac, 16)) {
		t.Fatalf("the packet: %x", p)
	}

	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	defer func(g time.Duration) { wakeGap = g }(wakeGap)
	wakeGap = time.Millisecond
	to := l.LocalAddr().(*net.UDPAddr).AddrPort()
	if n, err := SendWake(context.Background(), netip.MustParseAddr("127.0.0.1"), to, p); n != WakeTimes || err != nil {
		t.Fatal(n, err)
	}
	l.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := range WakeTimes {
		buf := make([]byte, 200)
		n, from, err := l.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], p) || !from.IP.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Fatalf("packet %d: %x from %v, %v", i+1, buf[:n], from, err)
		}
	}
	// The agent stopping: none more
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if n, err := SendWake(stopped, netip.MustParseAddr("127.0.0.1"), to, p); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal(n, err)
	}
}
