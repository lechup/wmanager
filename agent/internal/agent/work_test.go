package agent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

// A signed network's work (v1.4, part 16b): done only when the verified state lists the network with discovery on,
// the computer is in it then (from its address there) and not isolated, no other being done, and none within
// DiscoveryEvery (across restarts); else refused, saying why. What it found is given back; a failure, with its error;
// again when the server takes too many at once.
func TestTakeWork(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	given := map[string][]agentproto.WorkResult{}
	busyFor := 0 // the server's answers 429 to come
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutPrefix(r.URL.Path, "/api/agent/v1/work/")
		var res agentproto.WorkResult
		if !ok || r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Authorization"), "WM-Agent ") ||
			json.UnmarshalRead(r.Body, &res) != nil {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if busyFor > 0 {
			busyFor--
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		given[id] = append(given[id], res)
		io.WriteString(w, "{}")
	}))
	defer srv.Close()
	results := func(id string) []agentproto.WorkResult {
		mu.Lock()
		defer mu.Unlock()
		return given[id]
	}
	adapters := map[string]agentproto.Adapter{"00:16:3e:00:00:01": {Kind: agentproto.AdapterWiFi,
		IPv4: []string{"192.168.10.40/24"}, GatewayMAC: "00:16:3e:77:00:01"}, "00:16:3e:00:00:02": {Kind: agentproto.AdapterCable,
		IPv4: []string{"192.168.10.23/24", "fe80::1/64"}, GatewayMAC: "00:16:3e:77:00:01"}}
	var isolated bool
	var isoErr, discoverErr error
	release := make(chan struct{})
	var asked []string
	found := agentproto.Discovery{Swept: true, Random: 1, Devices: []agentproto.Found{{MAC: "00:80:77:12:34:56",
		IPv4: []string{"192.168.10.7"}, Ports: []int{9100}, Names: []agentproto.FoundName{}}}}
	c := &client.Client{Server: srv.URL, Key: newKey(t), HTTP: srv.Client(), Now: func() time.Time { return now }}
	dir := t.TempDir()
	defer func(w time.Duration) { GiveWorkWait = w }(GiveWorkWait)
	GiveWorkWait = time.Millisecond
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: func() time.Time { return now }, Client: c, Dir: dir,
		Identity:     Identity{Computer: "c-office-03"},
		ReadAdapters: func() (map[string]agentproto.Adapter, error) { return adapters, nil },
		Isolated:     func() (bool, error) { return isolated, isoErr }}
	ctx := context.Background()
	if a.workAfter() != -1 {
		t.Fatal("an agent that can't discover asks for work")
	}
	a.Discover = func(ctx context.Context, local netip.Addr, subnet netip.Prefix) (agentproto.Discovery, error) {
		mu.Lock()
		asked = append(asked, local.String()+" "+subnet.String())
		mu.Unlock()
		<-release
		return found, discoverErr
	}
	office := verify.Network{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01",
		Discovery: true}
	off := verify.Network{ID: "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01", Subnet: "192.168.20.0/24", GatewayMAC: "00:16:3e:77:00:02"}
	home := verify.Network{ID: "9a1b2c3d-4e5f-4a43-9d0f-5f1b8b2f1a02", Subnet: "192.168.1.0/24", GatewayMAC: "00:16:3e:77:00:09",
		Discovery: true}
	// A computer only enrolled (the state doesn't list it) does none
	a.view.Store(&heldView{state: &verify.State{Networks: []verify.Network{office, off, home}}})
	a.takeWork(ctx, []agentproto.Work{{Seq: 1, ID: "11111111-2222-4333-8444-000000000000", Kind: agentproto.WorkDiscovery, Network: office.ID}})
	if got := results("11111111-2222-4333-8444-000000000000"); len(got) != 1 || got[0].Refused != agentproto.RefusedNotInState {
		t.Fatalf("not listed: %+v", got)
	}
	a.view.Store(&heldView{state: &verify.State{Networks: []verify.Network{office, off, home},
		Computers: []verify.Computer{{ID: "c-office-03"}}}})
	id := func(n int) string { return fmt.Sprintf("11111111-2222-4333-8444-%012d", n) }
	work := func(n int, network string) agentproto.Work {
		return agentproto.Work{Seq: int64(n), ID: id(n), Kind: agentproto.WorkDiscovery, Network: network}
	}
	refused := func(n int, why string) {
		t.Helper()
		got := results(id(n))
		if len(got) != 1 || got[0].Refused != why || got[0].Discovery != nil {
			t.Fatalf("work %d: %+v, not refused %s", n, got, why)
		}
	}

	// Discovery off there, not in the state, the computer not in it, a kind not known, an id that isn't one: refused
	// (the last not even told); the seq kept
	a.takeWork(ctx, []agentproto.Work{work(1, off.ID), work(2, "5d4c3b2a-1f0e-4a43-9d0f-5f1b8b2f1a03"), work(3, home.ID),
		{Seq: 4, ID: id(4), Kind: "snmp", Network: office.ID}, {Seq: 5, ID: "../held", Kind: agentproto.WorkDiscovery, Network: office.ID}})
	refused(1, agentproto.RefusedNotInState)
	refused(2, agentproto.RefusedNotInState)
	refused(3, agentproto.RefusedNotIn)
	refused(4, agentproto.RefusedNotInState)
	if a.workAfter() != 5 || len(asked) != 0 {
		t.Fatalf("after: %d, asked %v", a.workAfter(), asked)
	}
	// Isolated, or isolation not known: refused
	isolated = true
	a.takeWork(ctx, []agentproto.Work{work(6, office.ID)})
	refused(6, agentproto.RefusedIsolated)
	isolated, isoErr = false, errors.New("not trusted")
	a.takeWork(ctx, []agentproto.Work{work(7, office.ID)})
	refused(7, agentproto.RefusedIsolated)
	isoErr = nil

	// Done from the cable's address; another while it runs: busy; the same handed again (two polls at once): done
	// once; what it found given back, again when the server takes too many
	a.takeWork(ctx, []agentproto.Work{work(8, office.ID), work(9, office.ID)})
	refused(9, agentproto.RefusedBusy)
	a.takeWork(ctx, []agentproto.Work{work(8, office.ID)})
	mu.Lock()
	busyFor = 2
	mu.Unlock()
	close(release)
	a.waitWork(5 * time.Second)
	if got := results(id(8)); len(got) != 1 || got[0].Refused != "" || got[0].Discovery == nil || len(got[0].Discovery.Devices) != 1 {
		t.Fatalf("done: %+v", got)
	}
	if strings.Join(asked, ",") != "192.168.10.23 192.168.10.0/24" {
		t.Fatalf("asked: %v", asked)
	}
	// Within 10 minutes, after a restart too: too soon; after, a failure given back with its error, cut to its limit
	now = now.Add(DiscoveryEvery - time.Second)
	a.work = workState{}
	a.takeWork(ctx, []agentproto.Work{work(10, office.ID)})
	refused(10, agentproto.RefusedTooSoon)
	now = now.Add(time.Second)
	discoverErr = errors.New(strings.Repeat("ż", 400))
	a.takeWork(ctx, []agentproto.Work{work(11, office.ID)})
	a.waitWork(5 * time.Second)
	if got := results(id(11)); len(got) != 1 || got[0].Refused != agentproto.RefusedFailed || len(got[0].Error) > agentproto.MaxWorkError ||
		!strings.HasPrefix(got[0].Error, "żż") || got[0].Discovery != nil {
		t.Fatalf("failed: %+v", got)
	}
	// A result that isn't valid (a device outside the subnet): failed, not given
	now = now.Add(DiscoveryEvery)
	discoverErr = nil
	found.Devices[0].IPv4 = []string{"10.0.0.7"}
	a.takeWork(ctx, []agentproto.Work{work(12, office.ID)})
	a.waitWork(5 * time.Second)
	if got := results(id(12)); len(got) != 1 || got[0].Refused != agentproto.RefusedFailed || got[0].Discovery != nil {
		t.Fatalf("not valid: %+v", got)
	}
	if a.workAfter() != 12 {
		t.Fatalf("after: %d", a.workAfter())
	}
}

func TestLocalIn(t *testing.T) {
	office := verify.Network{Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01"}
	for want, adapters := range map[string]map[string]agentproto.Adapter{
		"192.168.10.23": {"a": {Kind: agentproto.AdapterWiFi, IPv4: []string{"192.168.10.5/24"}, GatewayMAC: office.GatewayMAC},
			"b": {Kind: agentproto.AdapterCable, IPv4: []string{"192.168.10.40/24", "192.168.10.23/24"}, GatewayMAC: office.GatewayMAC}},
		"192.168.10.5": {"a": {Kind: agentproto.AdapterWiFi, IPv4: []string{"192.168.10.9/24", "192.168.10.5/24"}, GatewayMAC: office.GatewayMAC}},
		"": {"a": {Kind: agentproto.AdapterCable, IPv4: []string{"192.168.10.5/24"}, GatewayMAC: "00:16:3e:77:00:02"},
			"b": {Kind: agentproto.AdapterCable, IPv4: []string{"192.168.11.5/24", "x"}, GatewayMAC: office.GatewayMAC}},
	} {
		got, ok := agentproto.LocalIn(office, adapters)
		if ok != (want != "") || ok && got.String() != want {
			t.Errorf("want %q, got %s %v", want, got, ok)
		}
	}
}

// A network's discovery through the server (v1.4, part 16b): the agent's poll says it is in the signed network, the
// server asks the day's discovery and hands it to it in that poll, and the agent gives back what it found.
func TestDiscoveryThroughServer(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	id := a.Identity.Computer
	office := srv.Network(acme.admin, acme.id, id, "192.168.10.0/24", "00:16:3e:77:00:01", "192.168.10.23")
	raw, err := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
		Company: acme.chainID, Admins: 1, Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32), Settings: verify.DefaultSettings(),
		Computers: []verify.Computer{{ID: id, Name: "OFFICE-03"}}, Files: map[string]string{},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{},
		Networks: []verify.Network{{ID: office, Name: "LAN", Site: "Office", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01",
			Discovery: true, SNMP: []string{}}}})
	if err != nil {
		t.Fatal(err)
	}
	st, err := acme.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv.SubmitState(acme.admin, acme.id, st)
	a.ReadAdapters = func() (map[string]agentproto.Adapter, error) {
		return map[string]agentproto.Adapter{"00:16:3e:00:00:99": {Kind: agentproto.AdapterCable, IPv4: []string{"192.168.10.23/24"},
			GatewayMAC: "00:16:3e:77:00:01"}}, nil
	}
	var asked string
	a.Discover = func(ctx context.Context, local netip.Addr, subnet netip.Prefix) (agentproto.Discovery, error) {
		asked = local.String() + " " + subnet.String()
		return agentproto.Discovery{Swept: true, Random: 2, Devices: []agentproto.Found{{MAC: "00:80:77:12:34:56",
			IPv4: []string{"192.168.10.7"}, Ports: []int{631, 9100}, Maker: "Brother",
			Names: []agentproto.FoundName{{Source: agentproto.NameNetBIOS, Name: "PRN-OFFICE"}}}}}, nil
	}
	if _, err := a.Step(ctx); err != nil { // the state taken: no network known before it
		t.Fatal(err)
	}
	if got := srv.Discoveries(office); len(got) != 0 {
		t.Fatalf("before the agent said it was in the network: %v", got)
	}
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	a.waitWork(10 * time.Second)
	if got := srv.Discoveries(office); len(got) != 1 || got[0] != "done "+id+" 1" || asked != "192.168.10.23 192.168.10.0/24" {
		t.Fatalf("the discovery: %v, asked %q", got, asked)
	}
}
