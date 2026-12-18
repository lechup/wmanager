package web

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	nets "github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/work"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// A network's watched devices (v1.4, part 38a-2): an administrator watches a found device by its MAC address, or one
// by its address; a computer of the network is handed them every few minutes (work "monitor", the devices in their
// order), and the checks it gives back tell each up, another device at its address, or a MAC address learned; the
// device's page shows its shares up, its hours and its last checks; a discovery that finds it elsewhere moves it; the
// export has them; the checks and the monitoring's work are pruned; one stops being watched.
func TestWatchedDevices(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	// A on a cable does the work; B's adapter is a device a discovery finds
	pcs := map[string]*fakeAgent{}
	for i, n := range []string{"A", "B"} {
		a := newAgent(t, e)
		pcs[n] = a
		spki, _ := x509.MarshalPKIXPublicKey(&a.key.PublicKey)
		exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, $3, $4)`, a.id, acme, spki, "PC-"+n)
		mac, kind := "00:16:3e:10:00:0"+string(rune('1'+i)), []string{"cable", "wifi"}[i]
		now := map[string]any{"adapters": map[string]any{mac: map[string]any{"kind": kind, "ipv4": []any{"192.168.10.2" + string(rune('0'+i)) + "/24"},
			"gateway": "192.168.10.1", "gateway_mac": "00:16:3e:77:00:01", "ssid": ""}}}
		raw, _ := jsonv2.Marshal(now)
		exec(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors) VALUES ($1, $2, $3, $3, '{}', $4, '{}')`,
			a.id, acme, e.clock.now(), string(raw))
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return nets.Note(ctx, tx, acme, a.id, now, nil, e.clock.now())
		}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := nets.List(ctx, e.panel.Store, me, acme, nil)
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	office := list[0].ID
	c := "/c/" + acme
	page := c + "/network/" + office
	owner.post(c+"/sites", url.Values{"name": {"Office"}})
	var site string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM sites WHERE company_id = $1`, acme).Scan(&site)
	}); err != nil {
		t.Fatal(err)
	}
	owner.get(page)
	owner.post(page, url.Values{"name": {"Office LAN"}, "site": {site}})
	// Before a state turns monitoring on: the section says it isn't checked
	owner.get(page)
	if !strings.Contains(owner.last, `id="watched"`) || !strings.Contains(owner.last, "doesn&#39;t turn monitoring on") ||
		!strings.Contains(owner.last, "No device is watched here.") {
		t.Fatalf("before the state: %.6000s", owner.last)
	}
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: hex.EncodeToString(h[:]), Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pcs["A"].id, Name: "PC-A"}, {ID: pcs["B"].id, Name: "PC-B"}},
		Networks: []verify.Network{{ID: office, Name: "Office LAN", Site: "Office", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01",
			Discovery: true, Monitoring: true, SNMP: []string{}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, err := anna.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	poll := func() []agentproto.Work {
		t.Helper()
		p := "/api/agent/v1/poll?lists=1&admins=0&serial=0&level=5&networks=" + office + ":cable&mains=1&work=0"
		code, out := e.agentCall(http.MethodGet, strings.TrimPrefix(p, "/api/agent/v1/"), pcs["A"].authorization(http.MethodGet, p, e.clock.now(), nil), nil)
		var got struct {
			Work []agentproto.Work `json:"work"`
		}
		if code != http.StatusOK || jsonv2.Unmarshal(out, &got) != nil {
			t.Fatalf("A's poll: %d %s", code, out)
		}
		return got.Work
	}
	give := func(id string, res agentproto.WorkResult) int {
		t.Helper()
		body, _ := jsonv2.Marshal(res)
		wp := "/api/agent/v1/work/" + id
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+wp, bytes.NewReader(body))
		req.Header.Set("Authorization", pcs["A"].authorization(http.MethodPost, wp, e.clock.now(), body))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	// With nothing watched, a monitoring of the link alone first (part 38c-2), its measurement given back
	ws := poll()
	if len(ws) != 1 || ws[0].Kind != agentproto.WorkMonitor || len(ws[0].Devices) != 0 {
		t.Fatalf("work with nothing watched: %+v", ws)
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Link: &agentproto.Link{Target: agentproto.LinkTargetServer, Sent: 10,
		DNS: agentproto.LinkOK, Request: agentproto.LinkOK}}); code != http.StatusOK {
		t.Fatalf("the link's measurement: %d", code)
	}
	// The day's discovery: a printer, a NAS that answers nothing, and B
	ws = poll()
	if len(ws) != 1 || ws[0].Kind != agentproto.WorkDiscovery {
		t.Fatalf("the discovery: %+v", ws)
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Discovery: &agentproto.Discovery{Swept: true, Devices: []agentproto.Found{
		{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.7"}, Ports: []int{9100}, Maker: "Brother", Model: "HL-L2350DW",
			Names: []agentproto.FoundName{}},
		{MAC: "00:16:3e:10:00:02", IPv4: []string{"192.168.10.21"}, Ports: []int{445}, Names: []agentproto.FoundName{}}}}}); code != http.StatusOK {
		t.Fatalf("the discovery's result: %d", code)
	}
	if ws := poll(); len(ws) != 0 {
		t.Fatalf("work within 5 minutes: %+v", ws)
	}
	e.clock.add(work.MonitorEvery)

	// Watched: the printer by its MAC address (the form's name its UPnP maker and model), a NAS by its address; refused:
	// an address outside the subnet or not a host's, one watched already, a MAC address watched already, a company's
	// computer, no name; a person may not
	watch := func(b *browser, v url.Values) int {
		t.Helper()
		b.get(page)
		code, _ := b.post(page+"/watch", v)
		return code
	}
	owner.get(page)
	if !strings.Contains(owner.last, `value="Brother HL-L2350DW"`) || strings.Count(owner.last, `name="watch_mac"`) != 1 ||
		strings.Contains(owner.last, "doesn&#39;t turn monitoring on") {
		t.Fatalf("the watch forms: %.9000s", owner.last)
	}
	if code := watch(owner, url.Values{"watch_mac": {"00:80:77:12:34:56"}, "watch_name": {"Reception printer"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, ">Reception printer</a>") || !strings.Contains(owner.last, "Not checked yet") ||
		!strings.Contains(owner.last, ">Watched</a>") || strings.Contains(owner.last, `name="watch_mac"`) {
		t.Fatalf("watched by MAC: %d %.9000s", code, owner.last)
	}
	for v, want := range map[*url.Values]int{
		{"watch_address": {"10.0.0.5"}, "watch_name": {"Far"}}:                         http.StatusBadRequest,
		{"watch_address": {"192.168.10.255"}, "watch_name": {"Broadcast"}}:             http.StatusBadRequest,
		{"watch_address": {"192.168.10.7"}, "watch_name": {"Again"}}:                   http.StatusConflict,
		{"watch_mac": {"00:80:77:12:34:56"}, "watch_name": {"Again"}}:                  http.StatusConflict,
		{"watch_mac": {"00:16:3e:10:00:02"}, "watch_name": {"B"}}:                      http.StatusNotFound,
		{"watch_address": {"192.168.10.50"}, "watch_name": {" "}}:                      http.StatusBadRequest,
		{"watch_address": {"192.168.10.50"}, "watch_name": {"NAS\x07"}}:                http.StatusBadRequest,
		{"watch_mac": {"00:80:77:99:99:99"}, "watch_name": {"Not found"}}:              http.StatusNotFound,
		{"watch_address": {""}, "watch_mac": {""}, "watch_name": {"Nothing to watch"}}: http.StatusBadRequest,
	} {
		if code := watch(owner, *v); code != want {
			t.Fatalf("%v: %d, not %d", *v, code, want)
		}
	}
	if code := watch(person, url.Values{"watch_address": {"192.168.10.50"}, "watch_name": {"Mine"}}); code != http.StatusForbidden {
		t.Fatalf("a person: %d", code)
	}
	if code := watch(owner, url.Values{"watch_address": {" 192.168.10.50 "}, "watch_name": {"NAS"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, ">NAS</a>") || !strings.Contains(owner.last, "not known yet") {
		t.Fatalf("watched by address: %d %.9000s", code, owner.last)
	}
	watched, err := nets.ListWatched(ctx, e.panel.Store, me, acme, office, nil)
	if err != nil || len(watched) != 2 || watched[0].Name != "Reception printer" || watched[0].Address != "192.168.10.7" ||
		watched[0].MAC != "00:80:77:12:34:56" || watched[1].Address != "192.168.10.50" || watched[1].MAC != "" {
		t.Fatalf("watched: %+v %v", watched, err)
	}
	printer, nas := watched[0].ID, watched[1].ID

	// The monitoring handed with both, in their addresses' order; a result not of them refused; the checks taken: the
	// printer up, the NAS (no ping, only ARP) up with its MAC address learned
	ws = poll()
	if len(ws) != 1 || ws[0].Kind != agentproto.WorkMonitor || len(ws[0].Devices) != 2 ||
		ws[0].Devices[0] != (agentproto.Watched{ID: printer, Address: "192.168.10.7", MAC: "00:80:77:12:34:56"}) ||
		ws[0].Devices[1] != (agentproto.Watched{ID: nas, Address: "192.168.10.50"}) {
		t.Fatalf("the monitoring: %+v", ws)
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, RTT: 3}}}); code != http.StatusBadRequest {
		t.Fatalf("checks of one: %d", code)
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, RTT: 3, MAC: "00:80:77:12:34:56"},
		{ID: nas, MAC: "00:11:32:aa:bb:cc"}}}); code != http.StatusOK {
		t.Fatalf("the checks: %d", code)
	}
	if ws := poll(); len(ws) != 0 {
		t.Fatalf("again within 5 minutes: %+v", ws)
	}
	owner.get(page)
	for _, want := range []string{"Up · 3 ms", "<code>00:11:32:aa:bb:cc</code>", "Synology"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("no %q: %.9000s", want, owner.last)
		}
	}

	// Five minutes on: handed again; the printer's address has another device (A, a company computer), the NAS's one
	// with a random MAC address (not kept)
	e.clock.add(work.MonitorEvery)
	ws = poll()
	if len(ws) != 1 || ws[0].Kind != agentproto.WorkMonitor || ws[0].Devices[1].MAC != "00:11:32:aa:bb:cc" {
		t.Fatalf("the next monitoring: %+v", ws)
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, RTT: 1, MAC: "00:16:3e:10:00:01"},
		{ID: nas, MAC: "02:11:22:33:44:55"}}}); code != http.StatusOK {
		t.Fatalf("the next checks: %d", code)
	}
	owner.get(page)
	if !strings.Contains(owner.last, "Another device at its address: 00:16:3e:10:00:01") ||
		!strings.Contains(owner.last, "Another device at its address (a random MAC address)") || strings.Contains(owner.last, "02:11:22") {
		t.Fatalf("not up: %.9000s", owner.last)
	}
	// The printer's page: half its checks up, its hours, its checks by PC-A; a person sees it, without the form
	owner.get(page + "/watched/" + printer)
	for _, want := range []string{"<h1>Reception printer</h1>", "50% of 2 checks", "Up in the last 30 days", `class="down"`,
		"PC-A</a>", "<code>00:16:3e:10:00:01</code>", "Stop watching", `width="504"`} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the printer's page: no %q: %.9000s", want, owner.last)
		}
	}
	if code, _ := person.get(page + "/watched/" + printer); code != http.StatusNotFound {
		t.Fatalf("a person who doesn't see the network: %d", code)
	}
	// A person whose rights reach B (at the network's site): the device and its checks, not the computer that checked it,
	// nor A's MAC address at its address
	owner.get("/admin")
	pid := owner.idOf("person@example.com")
	exec(`INSERT INTO member_rights (account_id, company_id, computers, rights) VALUES ($1, $2, $3, '{data}')`,
		pid, acme, []string{pcs["B"].id})
	exec(`INSERT INTO records (company_id, computer_id, site_id, set_at) VALUES ($1, $2, $3, now())`, acme, pcs["B"].id, site)
	if code, body := person.get(page + "/watched/" + printer); code != http.StatusOK || !strings.Contains(body, "50% of 2 checks") ||
		strings.Contains(body, "PC-A") || strings.Contains(body, "Stop watching") || strings.Contains(body, "00:16:3e:10:00:01") ||
		!strings.Contains(body, "<strong>Another device at its address</strong>") || !strings.Contains(body, "<td>not shown</td>") {
		t.Fatalf("a person's: %d %.9000s", code, body)
	}
	if code, body := person.get(page); code != http.StatusOK || !strings.Contains(body, ">Reception printer</a>") ||
		strings.Contains(body, `name="watch_address"`) {
		t.Fatalf("a person's network: %d %.9000s", code, body)
	}
	if code, _ := owner.get(page + "/watched/" + "3fba6824-e7fc-4543-a054-000000000099"); code != http.StatusNotFound {
		t.Fatalf("not watched: %d", code)
	}

	// A discovery finding the printer at another address: watched there
	e.clock.add(work.GivenEvery)
	owner.get(page)
	owner.post(page+"/discover", url.Values{})
	// (one piece of work at a time: the monitoring due first, its checks given back, then the discovery)
	var disc string
	for range 3 {
		for _, w := range poll() {
			if w.Kind == agentproto.WorkDiscovery {
				disc = w.ID
			} else if code := give(w.ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, MAC: "00:80:77:12:34:56"},
				{ID: nas}}}); code != http.StatusOK {
				t.Fatalf("checked: %d", code)
			}
		}
		if disc != "" {
			break
		}
	}
	if disc == "" {
		t.Fatal("no discovery")
	}
	if code := give(disc, agentproto.WorkResult{Discovery: &agentproto.Discovery{Devices: []agentproto.Found{
		{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.8"}, Ports: []int{9100}, Names: []agentproto.FoundName{}}}}}); code != http.StatusOK {
		t.Fatalf("the discovery's result: %d", code)
	}
	if watched, err := nets.ListWatched(ctx, e.panel.Store, me, acme, office, nil); err != nil || watched[0].Address != "192.168.10.8" {
		t.Fatalf("moved: %+v %v", watched, err)
	}

	// The export has them with their checks; the audit log the watches
	if code, body := owner.get(c + "/audit.json"); code != http.StatusOK || !strings.Contains(body, `"network.watch"`) {
		t.Fatalf("the audit log: %d %.3000s", code, body)
	}
	all, err := nets.All(ctx, e.panel.Store, me, acme)
	if err != nil || len(all) != 1 || len(all[0].WatchedAll) != 2 || all[0].WatchedAll[0].ID != printer {
		t.Fatalf("all: %+v %v", all, err)
	}
	if cs, err := nets.ExportChecks(ctx, e.panel.Store, me, acme, printer, time.Time{}, 2); err != nil || len(cs) != 2 || !cs[0].Up ||
		cs[1].Up || cs[1].MAC != "00:16:3e:10:00:01" {
		t.Fatalf("its checks: %+v %v", cs, err)
	} else if more, err := nets.ExportChecks(ctx, e.panel.Store, me, acme, printer, cs[1].At, 2); err != nil || len(more) != 1 {
		t.Fatalf("its next page: %+v %v", more, err)
	}
	if _, err := nets.ExportChecks(ctx, e.panel.Store, pid, acme, printer, time.Time{}, 2); !errors.Is(err, nets.ErrNotAdmin) {
		t.Fatalf("a person's export: %v", err)
	}

	// Stopped watching the NAS: gone with its checks; the printer's checks before a cut pruned (two of its three), the
	// monitoring's work a day on (its four, the link's alone first; the discoveries kept)
	owner.get(page + "/watched/" + nas)
	if code, _ := owner.post(page+"/watched/"+nas+"/remove", url.Values{}); code != http.StatusOK || strings.Contains(owner.last, ">NAS</a>") {
		t.Fatalf("unwatched: %d %.6000s", code, owner.last)
	}
	if code, _ := owner.get(page + "/watched/" + nas); code != http.StatusNotFound {
		t.Fatalf("its page: %d", code)
	}
	var checks, monitors int
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if n, err := nets.PruneChecks(ctx, tx, acme, e.clock.now().Add(-work.MonitorEvery+time.Second)); err != nil || n != 2 {
			t.Errorf("pruned checks: %d %v", n, err)
		}
		if n, err := nets.PruneWork(ctx, tx, acme, e.clock.now().Add(nets.MonitorKeep+time.Second)); err != nil || n != 4 {
			t.Errorf("pruned work: %d %v", n, err)
		}
		return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM device_checks), (SELECT count(*) FROM network_work WHERE kind = 'monitor')`).
			Scan(&checks, &monitors)
	}); err != nil {
		t.Fatal(err)
	}
	if checks != 1 || monitors != 0 {
		t.Fatalf("left: %d checks, %d monitorings", checks, monitors)
	}

	// A device watched by its address where a company computer answers: up, its MAC address not learned (the computer's
	// agent tells of it); then one with a random MAC address there: up, not learned, not kept
	if code := watch(owner, url.Values{"watch_address": {"192.168.10.60"}, "watch_name": {"Spare"}}); code != http.StatusOK {
		t.Fatalf("the spare: %d", code)
	}
	watched, err = nets.ListWatched(ctx, e.panel.Store, me, acme, office, nil)
	if err != nil || len(watched) != 2 || watched[1].Name != "Spare" {
		t.Fatalf("watched: %+v %v", watched, err)
	}
	spare := watched[1].ID
	for _, mac := range []string{"00:16:3e:10:00:02", "06:11:22:33:44:55"} {
		e.clock.add(work.MonitorEvery)
		ws = poll()
		if len(ws) != 1 || ws[0].Kind != agentproto.WorkMonitor || len(ws[0].Devices) != 2 || ws[0].Devices[1].ID != spare ||
			ws[0].Devices[1].MAC != "" {
			t.Fatalf("the spare's monitoring: %+v", ws)
		}
		if code := give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, MAC: "00:80:77:12:34:56"},
			{ID: spare, Answered: true, RTT: 1, MAC: mac}}}); code != http.StatusOK {
			t.Fatalf("the spare's checks: %d", code)
		}
	}
	var randomKept, randomSaid int
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE mac::text LIKE '06:%'), count(*) FILTER (WHERE random AND mac IS NULL AND up)
		                         FROM device_checks WHERE device_id = $1`, spare).Scan(&randomKept, &randomSaid)
	}); err != nil || randomKept != 0 || randomSaid != 1 {
		t.Fatalf("the random check: %d kept, %d said, %v", randomKept, randomSaid, err)
	}
	if watched, err := nets.ListWatched(ctx, e.panel.Store, me, acme, office, nil); err != nil || watched[1].MAC != "" || !watched[1].Up {
		t.Fatalf("the spare learned: %+v %v", watched, err)
	}

	// A monitoring refused as busy: that computer tried, not handed it again (the only one in the network now)
	e.clock.add(work.MonitorEvery)
	if ws = poll(); len(ws) != 1 || ws[0].Kind != agentproto.WorkMonitor {
		t.Fatalf("the monitoring to refuse: %+v", ws)
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Refused: agentproto.RefusedBusy}); code != http.StatusOK {
		t.Fatalf("refused: %d", code)
	}
	if ws := poll(); len(ws) != 0 {
		t.Fatalf("handed again: %+v", ws)
	}

	// A hundred watched: no more
	exec(`INSERT INTO watched_devices (network_id, company_id, name, address, added_at)
	      SELECT $1, $2, 'Filler ' || i, ('192.168.10.' || i)::inet, now() FROM generate_series(100, 197) i`, office, acme)
	if code := watch(owner, url.Values{"watch_address": {"192.168.10.250"}, "watch_name": {"One more"}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "at most 100 watched devices") || !strings.Contains(owner.last, `value="192.168.10.250"`) {
		t.Fatalf("the 101st: %d %.6000s", code, owner.last)
	}

	// Discoveries: the printer and the spare (its MAC address set) swapped by DHCP, both moved; the printer then found
	// at the broadcast address and another, moved to the other; found at its address among others, not moved
	exec(`UPDATE watched_devices SET mac = '00:11:32:00:00:60' WHERE id = $1`, spare)
	for _, step := range []struct {
		found          []agentproto.Found
		printer, spare string
	}{
		{[]agentproto.Found{{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.60"}}, {MAC: "00:11:32:00:00:60", IPv4: []string{"192.168.10.8"}}},
			"192.168.10.60", "192.168.10.8"},
		{[]agentproto.Found{{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.255", "192.168.10.100", "192.168.10.9"}}},
			"192.168.10.9", "192.168.10.8"},
		{[]agentproto.Found{{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.10", "192.168.10.9"}}}, "192.168.10.9", "192.168.10.8"},
		{[]agentproto.Found{{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.8"}}}, "192.168.10.9", "192.168.10.8"},
	} {
		for i := range step.found {
			step.found[i].Ports, step.found[i].Names = []int{}, []agentproto.FoundName{}
		}
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return nets.Found(ctx, tx, acme, office, agentproto.Discovery{Devices: step.found}, e.clock.now())
		}); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		ws, err := nets.ListWatched(ctx, e.panel.Store, me, acme, office, nil)
		for _, w := range ws {
			got[w.ID] = w.Address
		}
		if err != nil || got[printer] != step.printer || got[spare] != step.spare {
			t.Fatalf("after %+v: %v %v", step.found, got, err)
		}
	}
}
