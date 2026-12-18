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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/agent/internal/snmp"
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

// A monitoring of a signed network's watched devices (v1.4, part 38a): done only when the verified state lists the
// network with monitoring on, the agent can check, the devices are valid for the network, the computer is in it, no
// other work is being done, and its last monitoring of that network was CheckEvery ago at least (a discovery's limit
// apart); the checks given back, a failure with its error, checks that aren't valid as a failure.
func TestTakeMonitor(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	given := map[string][]agentproto.WorkResult{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := strings.CutPrefix(r.URL.Path, "/api/agent/v1/work/")
		var res agentproto.WorkResult
		if json.UnmarshalRead(r.Body, &res) != nil {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		mu.Lock()
		given[id] = append(given[id], res)
		mu.Unlock()
		io.WriteString(w, "{}")
	}))
	defer srv.Close()
	results := func(id string) []agentproto.WorkResult {
		mu.Lock()
		defer mu.Unlock()
		return given[id]
	}
	c := &client.Client{Server: srv.URL, Key: newKey(t), HTTP: srv.Client(), Now: func() time.Time { return now }}
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: func() time.Time { return now }, Client: c, Dir: t.TempDir(),
		Identity: Identity{Computer: "c-office-03"},
		ReadAdapters: func() (map[string]agentproto.Adapter, error) {
			return map[string]agentproto.Adapter{"00:16:3e:00:00:02": {Kind: agentproto.AdapterCable, IPv4: []string{"192.168.10.23/24"},
				GatewayMAC: "00:16:3e:77:00:01"}, "00:16:3e:00:00:03": {Kind: agentproto.AdapterCable, IPv4: []string{"192.168.20.23/24"},
				GatewayMAC: "00:16:3e:77:00:02"}}, nil
		}}
	release := make(chan struct{}, 10)
	a.Discover = func(context.Context, netip.Addr, netip.Prefix) (agentproto.Discovery, error) {
		<-release
		return agentproto.Discovery{Devices: []agentproto.Found{}}, nil
	}
	office := verify.Network{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01",
		Discovery: true, Monitoring: true}
	off := verify.Network{ID: "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01",
		Discovery: true}
	lab := verify.Network{ID: "5d4c3b2a-1f0e-4a43-9d0f-5f1b8b2f1a03", Subnet: "192.168.20.0/24", GatewayMAC: "00:16:3e:77:00:02",
		Monitoring: true}
	a.view.Store(&heldView{state: &verify.State{Networks: []verify.Network{office, off, lab}, Computers: []verify.Computer{{ID: "c-office-03"}}}})
	devices := []agentproto.Watched{{ID: "3fba6824-e7fc-4543-a054-000000000001", Address: "192.168.10.7", MAC: "00:80:77:12:34:56"},
		{ID: "3fba6824-e7fc-4543-a054-000000000002", Address: "192.168.10.8"}}
	id := func(n int) string { return fmt.Sprintf("11111111-2222-4333-8444-%012d", n) }
	monitor := func(n int, network string, ws []agentproto.Watched) agentproto.Work {
		return agentproto.Work{Seq: int64(n), ID: id(n), Kind: agentproto.WorkMonitor, Network: network, Devices: ws}
	}
	refused := func(n int, why string) {
		t.Helper()
		got := results(id(n))
		if len(got) != 1 || got[0].Refused != why || got[0].Checks != nil {
			t.Fatalf("work %d: %+v, not refused %s", n, got, why)
		}
	}
	ctx := context.Background()

	// An agent that can't check: refused as not on
	a.takeWork(ctx, []agentproto.Work{monitor(1, office.ID, devices)})
	refused(1, agentproto.RefusedNotInState)
	var asked []string
	checks := []agentproto.Check{{ID: devices[0].ID, Answered: true, RTT: 2, MAC: devices[0].MAC}, {ID: devices[1].ID}}
	var checkErr error
	a.Check = func(ctx context.Context, local netip.Addr, ws []agentproto.Watched) ([]agentproto.Check, error) {
		mu.Lock()
		asked = append(asked, fmt.Sprint(local, len(ws)))
		mu.Unlock()
		return checks, checkErr
	}
	// Monitoring off there; devices not valid for the network (one outside its subnet): refused, the latter as failed
	a.takeWork(ctx, []agentproto.Work{monitor(2, off.ID, devices),
		monitor(3, office.ID, []agentproto.Watched{{ID: devices[0].ID, Address: "10.0.0.7"}})})
	refused(2, agentproto.RefusedNotInState)
	if got := results(id(3)); len(got) != 1 || got[0].Refused != agentproto.RefusedFailed || got[0].Error == "" {
		t.Fatalf("devices not valid: %+v", got)
	}
	// Checked from the cable's address, the checks given back
	a.takeWork(ctx, []agentproto.Work{monitor(4, office.ID, devices)})
	a.waitWork(5 * time.Second)
	if got := results(id(4)); len(got) != 1 || got[0].Refused != "" || len(got[0].Checks) != 2 || got[0].Checks[0] != checks[0] {
		t.Fatalf("checked: %+v", got)
	}
	if strings.Join(asked, ",") != "192.168.10.23 2" {
		t.Fatalf("asked: %v", asked)
	}
	// Within CheckEvery: too soon; another network's monitoring isn't (each network's own limit), nor a discovery
	now = now.Add(CheckEvery - time.Second)
	a.takeWork(ctx, []agentproto.Work{monitor(5, office.ID, devices)})
	refused(5, agentproto.RefusedTooSoon)
	labDevices := []agentproto.Watched{{ID: devices[0].ID, Address: "192.168.20.7"}, {ID: devices[1].ID, Address: "192.168.20.8"}}
	a.takeWork(ctx, []agentproto.Work{monitor(15, lab.ID, labDevices)})
	a.waitWork(5 * time.Second)
	if got := results(id(15)); len(got) != 1 || got[0].Refused != "" || len(got[0].Checks) != 2 {
		t.Fatalf("the lab's: %+v", got)
	}
	if asked[len(asked)-1] != "192.168.20.23 2" {
		t.Fatalf("asked: %v", asked)
	}
	a.takeWork(ctx, []agentproto.Work{{Seq: 6, ID: id(6), Kind: agentproto.WorkDiscovery, Network: office.ID}})
	// While the discovery runs: busy
	now = now.Add(time.Second)
	a.takeWork(ctx, []agentproto.Work{monitor(7, office.ID, devices)})
	refused(7, agentproto.RefusedBusy)
	release <- struct{}{}
	a.waitWork(5 * time.Second)
	if got := results(id(6)); len(got) != 1 || got[0].Refused != "" || got[0].Discovery == nil {
		t.Fatalf("the discovery: %+v", got)
	}
	// A failure given back with its error; checks that aren't valid (one missing) as a failure
	checkErr = errors.New("no adapter has the address 192.168.10.23")
	a.takeWork(ctx, []agentproto.Work{monitor(8, office.ID, devices)})
	a.waitWork(5 * time.Second)
	if got := results(id(8)); len(got) != 1 || got[0].Refused != agentproto.RefusedFailed || got[0].Error != checkErr.Error() {
		t.Fatalf("failed: %+v", got)
	}
	now, checkErr, checks = now.Add(CheckEvery), nil, checks[:1]
	a.takeWork(ctx, []agentproto.Work{monitor(9, office.ID, devices)})
	a.waitWork(5 * time.Second)
	if got := results(id(9)); len(got) != 1 || got[0].Refused != agentproto.RefusedFailed || got[0].Checks != nil {
		t.Fatalf("not valid: %+v", got)
	}
	// The agent stopping during the checks: nothing given back (the server asks again)
	now = now.Add(CheckEvery)
	stop, cancel := context.WithCancel(ctx)
	started := make(chan struct{})
	a.Check = func(ctx context.Context, local netip.Addr, ws []agentproto.Watched) ([]agentproto.Check, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	a.takeWork(stop, []agentproto.Work{monitor(10, office.ID, devices)})
	<-started
	cancel()
	a.waitWork(5 * time.Second)
	if got := results(id(10)); len(got) != 0 {
		t.Fatalf("stopping: %+v", got)
	}
}

// A monitoring's SNMP (v1.4, part 38b): the secrets' values the server gives with the work, each checked against the
// state's hash, each one the state lists for the network and SNMP's credentials; a device read only at its own MAC
// address, from the computer's address there, once in SNMPEvery; each other told why not, none read without the
// values.
func TestMonitorSNMP(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	company := strings.Repeat("ab", 32)
	values := map[string]string{
		"SnmpPrinters": `{"version": "2c", "community": "office-ro"}`,
		"SnmpNas":      `{"version": "3", "user": "wm", "auth": "sha256", "auth_pass": "12345678", "priv": "aes128", "priv_pass": "abcdefgh"}`,
		"SnmpBad":      `not SNMP's`,
		"SnmpOutside":  `{"version": "2c", "community": "elsewhere"}`,
	}
	secrets := map[string]string{}
	var given []client.Secret
	for name, v := range values {
		salt := []byte("salt-of-" + name)
		secrets[name] = verify.SecretHash(company, name, salt, []byte(v))
		given = append(given, client.Secret{Name: name, Salt: salt, Value: []byte(v)})
	}
	given = append(given, client.Secret{Name: "SnmpNas", Salt: []byte("x"), Value: []byte(`{"version": "2c", "community": "a-hacked-one"}`)})
	var mu sync.Mutex
	results := map[string][]agentproto.WorkResult{}
	var asked []string
	withhold := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/v1/secrets" {
			mu.Lock()
			asked = append(asked, r.URL.Query().Get("work"))
			no := withhold
			mu.Unlock()
			if no {
				http.Error(w, `{"error": "no such work"}`, http.StatusNotFound)
				return
			}
			raw, _ := json.Marshal(map[string]any{"secrets": given})
			w.Write(raw)
			return
		}
		id, _ := strings.CutPrefix(r.URL.Path, "/api/agent/v1/work/")
		var res agentproto.WorkResult
		if json.UnmarshalRead(r.Body, &res) != nil {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		mu.Lock()
		results[id] = append(results[id], res)
		mu.Unlock()
		io.WriteString(w, "{}")
	}))
	defer srv.Close()
	c := &client.Client{Server: srv.URL, Key: newKey(t), HTTP: srv.Client(), Now: func() time.Time { return now }}
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: func() time.Time { return now }, Client: c, Dir: t.TempDir(),
		Identity: Identity{Computer: "c-office-03"},
		ReadAdapters: func() (map[string]agentproto.Adapter, error) {
			return map[string]agentproto.Adapter{"00:16:3e:00:00:02": {Kind: agentproto.AdapterCable, IPv4: []string{"192.168.10.23/24"},
				GatewayMAC: "00:16:3e:77:00:01"}}, nil
		},
		Discover: func(context.Context, netip.Addr, netip.Prefix) (agentproto.Discovery, error) {
			return agentproto.Discovery{}, nil
		}}
	office := verify.Network{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01",
		Monitoring: true, SNMP: []string{"SnmpPrinters", "SnmpNas", "SnmpBad"}}
	a.view.Store(&heldView{state: &verify.State{Company: company, Secrets: secrets, Networks: []verify.Network{office},
		Computers: []verify.Computer{{ID: "c-office-03"}}}})
	dev := func(n int, mac, secret string) agentproto.Watched {
		return agentproto.Watched{ID: fmt.Sprintf("3fba6824-e7fc-4543-a054-%012d", n), Address: fmt.Sprintf("192.168.10.%d", n), MAC: mac,
			SNMP: secret}
	}
	devices := []agentproto.Watched{
		dev(7, "00:80:77:12:34:56", "SnmpPrinters"),  // read
		dev(8, "00:11:32:aa:bb:cc", "SnmpNas"),       // read: its value the state's, the hacked one given after it left out
		dev(9, "00:80:77:00:00:09", "SnmpBad"),       // not SNMP's credentials
		dev(10, "00:80:77:00:00:10", "SnmpOutside"),  // not the network's
		dev(11, "00:80:77:00:00:11", "SnmpPrinters"), // another device at its address
		dev(12, "00:80:77:00:00:12", ""),             // not asked
	}
	a.Check = func(ctx context.Context, local netip.Addr, ws []agentproto.Watched) ([]agentproto.Check, error) {
		out := []agentproto.Check{}
		for _, w := range ws {
			mac := w.MAC
			if w.ID == devices[4].ID {
				mac = "00:16:3e:99:00:01"
			}
			out = append(out, agentproto.Check{ID: w.ID, Answered: true, MAC: mac})
		}
		return out, nil
	}
	var reads []string
	a.ReadSNMP = func(ctx context.Context, tg snmp.Target, s agentproto.SNMPSecret) agentproto.SNMPRead {
		mu.Lock()
		reads = append(reads, tg.Local.String()+">"+tg.Address.String()+" "+s.Version+s.Community+s.User)
		mu.Unlock()
		return agentproto.SNMPRead{Uptime: 3600, Supplies: []agentproto.Supply{{Name: "Black Toner", Level: 7, Max: 100}}}
	}
	work := func(n int) agentproto.Work {
		return agentproto.Work{Seq: int64(n), ID: fmt.Sprintf("11111111-2222-4333-8444-%012d", n), Kind: agentproto.WorkMonitor,
			Network: office.ID, Devices: devices}
	}
	monitor := func(n int) []agentproto.Check {
		t.Helper()
		a.takeWork(context.Background(), []agentproto.Work{work(n)})
		a.waitWork(5 * time.Second)
		mu.Lock()
		defer mu.Unlock()
		got := results[work(n).ID]
		if len(got) != 1 || got[0].Refused != "" || len(got[0].Checks) != len(devices) ||
			!got[0].Valid(agentproto.WorkMonitor, netip.MustParsePrefix(office.Subnet), devices) {
			t.Fatalf("monitoring %d: %+v", n, got)
		}
		return got[0].Checks
	}
	why := func(cs []agentproto.Check) string {
		var out []string
		for _, c := range cs {
			switch {
			case c.SNMP == nil:
				out = append(out, "-")
			case c.SNMP.Error == "":
				out = append(out, fmt.Sprint("read ", c.SNMP.Uptime))
			default:
				out = append(out, c.SNMP.Error)
			}
		}
		return strings.Join(out, ",")
	}
	cs := monitor(1)
	if got := why(cs); got != "read 3600,read 3600,secret,not_allowed,other_device,-" {
		t.Fatalf("the first: %s", got)
	}
	slices.Sort(reads)
	if strings.Join(reads, ";") != "192.168.10.23>192.168.10.7 2coffice-ro;192.168.10.23>192.168.10.8 3wm" {
		t.Fatalf("read: %v", reads)
	}
	if strings.Join(asked, ",") != work(1).ID {
		t.Fatalf("secrets asked: %v", asked)
	}
	// A minute on: the devices read too soon (the secrets asked for the one not read yet); also under other ids the
	// server gives them, the secrets not asked when none is to be read; five minutes on, read again
	now = now.Add(CheckEvery)
	if got := why(monitor(2)); got != "too_soon,too_soon,secret,not_allowed,other_device,-" || len(asked) != 2 {
		t.Fatalf("a minute on: %s, asked %v", got, asked)
	}
	now = now.Add(CheckEvery)
	renamed := work(7)
	renamed.Devices = slices.Clone(devices[:2])
	for i := range renamed.Devices {
		renamed.Devices[i].ID = fmt.Sprintf("4fba6824-e7fc-4543-a054-%012d", i)
	}
	a.takeWork(context.Background(), []agentproto.Work{renamed})
	a.waitWork(5 * time.Second)
	mu.Lock()
	if got := results[renamed.ID]; len(got) != 1 || why(got[0].Checks) != "too_soon,too_soon" || len(asked) != 2 {
		t.Fatalf("other ids: %+v, asked %v", got, asked)
	}
	mu.Unlock()
	now = now.Add(SNMPEvery)
	if got := why(monitor(3)); got != "read 3600,read 3600,secret,not_allowed,other_device,-" {
		t.Fatalf("five minutes on: %s", got)
	}
	// The values withheld: none read (another device at its address said first: nothing would be sent to it anyway)
	now = now.Add(SNMPEvery)
	mu.Lock()
	withhold = true
	mu.Unlock()
	if got := why(monitor(4)); got != "secret,secret,secret,not_allowed,other_device,-" {
		t.Fatalf("withheld: %s", got)
	}
	if len(reads) != 4 {
		t.Fatalf("read: %v", reads)
	}
	// Checks that aren't of the devices handed (one missing): failed, none read
	now = now.Add(SNMPEvery)
	check := a.Check
	a.Check = func(ctx context.Context, local netip.Addr, ws []agentproto.Watched) ([]agentproto.Check, error) {
		cs, err := check(ctx, local, ws)
		return cs[1:], err
	}
	a.takeWork(context.Background(), []agentproto.Work{work(6)})
	a.waitWork(5 * time.Second)
	mu.Lock()
	if got := results[work(6).ID]; len(got) != 1 || got[0].Refused != agentproto.RefusedFailed || len(reads) != 4 {
		t.Fatalf("checks not valid: %+v %v", got, reads)
	}
	mu.Unlock()
	a.Check = check
	// A monitoring naming no secret asks for none
	now = now.Add(CheckEvery)
	plain := []agentproto.Watched{dev(12, "00:80:77:00:00:12", "")}
	a.takeWork(context.Background(), []agentproto.Work{{Seq: 5, ID: work(5).ID, Kind: agentproto.WorkMonitor, Network: office.ID, Devices: plain}})
	a.waitWork(5 * time.Second)
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 4 || len(results[work(5).ID]) != 1 || results[work(5).ID][0].Checks[0].SNMP != nil {
		t.Fatalf("no secret: %v %+v", asked, results[work(5).ID])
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

// A monitoring's link (v1.4, part 38c): measured with the checks, from the computer's address there, toward the
// server's host, the request it times the server's /healthz from that address; with no devices, the link only (refused by an agent that
// can't measure it); one not measured (no adapter now) left out.
func TestMonitorLink(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	given := map[string][]agentproto.WorkResult{}
	health := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			mu.Lock()
			health++
			mu.Unlock()
			io.WriteString(w, "ok\n")
			return
		}
		id, _ := strings.CutPrefix(r.URL.Path, "/api/agent/v1/work/")
		var res agentproto.WorkResult
		if json.UnmarshalRead(r.Body, &res) != nil {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		mu.Lock()
		given[id] = append(given[id], res)
		mu.Unlock()
		io.WriteString(w, "{}")
	}))
	defer srv.Close()
	results := func(id string) []agentproto.WorkResult {
		mu.Lock()
		defer mu.Unlock()
		return given[id]
	}
	c := &client.Client{Server: srv.URL, Key: newKey(t), HTTP: srv.Client(), Now: func() time.Time { return now }}
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: func() time.Time { return now }, Client: c, Dir: t.TempDir(),
		Identity: Identity{Computer: "c-office-03"},
		ReadAdapters: func() (map[string]agentproto.Adapter, error) {
			return map[string]agentproto.Adapter{"00:16:3e:00:00:02": {Kind: agentproto.AdapterCable, IPv4: []string{"192.168.10.23/24"},
				GatewayMAC: "00:16:3e:77:00:01"}}, nil
		},
		Discover: func(context.Context, netip.Addr, netip.Prefix) (agentproto.Discovery, error) {
			return agentproto.Discovery{}, nil
		},
		Check: func(ctx context.Context, local netip.Addr, ws []agentproto.Watched) ([]agentproto.Check, error) {
			out := []agentproto.Check{}
			for _, w := range ws {
				out = append(out, agentproto.Check{ID: w.ID, Answered: true, RTT: 1})
			}
			return out, nil
		}}
	office := verify.Network{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01",
		Monitoring: true}
	a.view.Store(&heldView{state: &verify.State{Networks: []verify.Network{office}, Computers: []verify.Computer{{ID: "c-office-03"}}}})
	id := func(n int) string { return fmt.Sprintf("11111111-2222-4333-8444-%012d", n) }
	monitor := func(n int, ws []agentproto.Watched) agentproto.Work {
		return agentproto.Work{Seq: int64(n), ID: id(n), Kind: agentproto.WorkMonitor, Network: office.ID, Devices: ws}
	}
	ctx := t.Context()

	// An agent that can't measure: a monitoring without devices refused
	a.takeWork(ctx, []agentproto.Work{monitor(1, nil)})
	if got := results(id(1)); len(got) != 1 || got[0].Refused != agentproto.RefusedNotInState {
		t.Fatalf("no link: %+v", got)
	}
	var measured []string
	var linkErr error
	a.MeasureLink = func(ctx context.Context, local netip.Addr, subnet netip.Prefix, host string, request func(context.Context) error) (agentproto.Link, error) {
		err := request(ctx)
		mu.Lock()
		measured = append(measured, fmt.Sprint(local, " ", subnet, " ", host, " ", err))
		mu.Unlock()
		return agentproto.Link{Target: agentproto.LinkTargetServer, Hop: "83.1.2.3", Sent: agentproto.LinkProbes, Answered: 10, RTT: 4,
			RTTMax: 9, DNS: agentproto.LinkNone, Request: agentproto.LinkOK, RequestMs: 3}, linkErr
	}
	// The link only
	a.takeWork(ctx, []agentproto.Work{monitor(2, nil)})
	a.waitWork(5 * time.Second)
	if got := results(id(2)); len(got) != 1 || got[0].Refused != "" || len(got[0].Checks) != 0 || got[0].Link == nil || got[0].Link.Hop != "83.1.2.3" {
		t.Fatalf("the link: %+v", got)
	}
	// (the request from the computer's address there: this one has none, it can't be made)
	if len(measured) != 1 || !strings.HasPrefix(measured[0], "192.168.10.23 192.168.10.0/24 127.0.0.1 ") ||
		!strings.Contains(measured[0], "192.168.10.23") || strings.HasSuffix(measured[0], "<nil>") || health != 0 {
		t.Fatalf("measured: %v %d", measured, health)
	}
	// With devices: both
	now = now.Add(CheckEvery)
	devices := []agentproto.Watched{{ID: "3fba6824-e7fc-4543-a054-000000000001", Address: "192.168.10.7"}}
	a.takeWork(ctx, []agentproto.Work{monitor(3, devices)})
	a.waitWork(5 * time.Second)
	if got := results(id(3)); len(got) != 1 || got[0].Refused != "" || len(got[0].Checks) != 1 || got[0].Link == nil {
		t.Fatalf("both: %+v", got)
	}
	// Not measured (the address gone): the checks without it; with no devices, a failure (not valid)
	now, linkErr = now.Add(CheckEvery), errors.New("no adapter has the address 192.168.10.23")
	a.takeWork(ctx, []agentproto.Work{monitor(4, devices)})
	a.waitWork(5 * time.Second)
	if got := results(id(4)); len(got) != 1 || got[0].Refused != "" || len(got[0].Checks) != 1 || got[0].Link != nil {
		t.Fatalf("not measured: %+v", got)
	}
	now = now.Add(CheckEvery)
	a.takeWork(ctx, []agentproto.Work{monitor(5, nil)})
	a.waitWork(5 * time.Second)
	if got := results(id(5)); len(got) != 1 || got[0].Refused != agentproto.RefusedFailed {
		t.Fatalf("nothing: %+v", got)
	}
}
