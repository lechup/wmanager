package web

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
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
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// A network's devices (v1.4, part 16c-2): what a discovery gave back kept by MAC address, a company's computer told
// by its inventory, the maker by the address's prefix; the page lists them by filter, an administrator marks one
// known (in the audit log) or not; a person sees no computer outside their rights; the random addresses counted per
// day, the most one discovery saw.
func TestNetworkDevices(t *testing.T) {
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
	// A on a cable does the discovery; B, on Wi-Fi, is a device it finds (its inventory has its MAC address)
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
			Discovery: true, SNMP: []string{}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, err := anna.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	owner.get(page)
	if strings.Contains(owner.last, `id="devices"`) {
		t.Fatalf("devices before any discovery: %.6000s", owner.last)
	}

	// A's poll takes the day's discovery; what it found given back
	p := "/api/agent/v1/poll?lists=1&admins=0&serial=0&level=5&networks=" + office + ":cable&mains=1&work=0"
	code, out := e.agentCall(http.MethodGet, strings.TrimPrefix(p, "/api/agent/v1/"), pcs["A"].authorization(http.MethodGet, p, e.clock.now(), nil), nil)
	var got struct {
		Work []agentproto.Work `json:"work"`
	}
	if code != http.StatusOK || jsonv2.Unmarshal(out, &got) != nil || len(got.Work) != 1 {
		t.Fatalf("A's poll: %d %s", code, out)
	}
	found := agentproto.Discovery{Swept: true, Random: 3, Devices: []agentproto.Found{
		{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.7"}, Ports: []int{9100}, Maker: "Brother", Model: "HL-L2350DW",
			Names: []agentproto.FoundName{{Source: agentproto.NameNetBIOS, Name: "PRN<1>"}}},
		{MAC: "00:16:3e:10:00:02", IPv4: []string{"192.168.10.21"}, Ports: []int{445}, Names: []agentproto.FoundName{}},
		{MAC: "70:b3:d5:00:10:00", IPv4: []string{"192.168.10.30"}, Ports: []int{80, 443}, Names: []agentproto.FoundName{}},
		{MAC: "00:50:c2:f7:10:00", IPv4: []string{"192.168.10.9"}, Ports: []int{22}, Names: []agentproto.FoundName{}}}}
	body, _ := jsonv2.Marshal(agentproto.WorkResult{Discovery: &found})
	wp := "/api/agent/v1/work/" + got.Work[0].ID
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+wp, bytes.NewReader(body))
	req.Header.Set("Authorization", pcs["A"].authorization(http.MethodPost, wp, e.clock.now(), body))
	resp, err := e.srv.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the result: %v %v", resp, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	// The page: by address, each kind, the makers (UPnP's, else the prefix's: MA-S, IAB), B the company's computer
	owner.get(page)
	l := owner.last
	for _, want := range []string{`id="devices"`, "<strong>All (4)</strong>", "Computers (1)</a>", "Known (0)</a>", "Unknown (3)</a>",
		"a printer", "Brother", "HL-L2350DW", "Brother industries, LTD.", "<code>PRN&lt;1&gt;</code>", "PC-B</a>",
		"a computer", "SOREDI touch systems GmbH", "a device with a web page", "RF Code", "a device with SSH", "80, 443",
		"in the last 90 days (at most 3 a day)", `width="450"`, "<title>" + e.clock.now().UTC().Format(time.DateOnly) + ": 3</title>"} {
		if !strings.Contains(l, want) {
			t.Fatalf("no %q: %.9000s", want, l)
		}
	}
	if i, j, k := strings.Index(l, "192.168.10.7"), strings.Index(l, "192.168.10.9<"), strings.Index(l, "192.168.10.30"); i < 0 || i > j || j > k {
		t.Fatalf("the order: %d %d %d", i, j, k)
	}
	if strings.Count(l, `name="device_name"`) != 3 { // no form for a computer
		t.Fatalf("the marks' forms: %d", strings.Count(l, `name="device_name"`))
	}
	// B's adapter no longer in its inventory (its cable out): still B's
	exec(`UPDATE inventories SET now = '{"adapters": {}}' WHERE computer_id = $1`, pcs["B"].id)
	if owner.get(page); !strings.Contains(owner.last, "PC-B</a>") || !strings.Contains(owner.last, "Computers (1)</a>") {
		t.Fatalf("B's adapter: %.6000s", owner.last)
	}

	// An administrator marks the printer known (notes kept, lines and all); refused: a name with a control
	// character, notes too long, an address not found; a person may not
	mark := func(b *browser, mac, name, notes string) int {
		t.Helper()
		b.get(page + "?devices=unknown")
		code, _ := b.post(page+"/device", url.Values{"mac": {mac}, "device_name": {name}, "device_notes": {notes}, "devices": {"unknown"}})
		return code
	}
	if code := mark(owner, "00:80:77:12:34:56", "Reception\x07printer", ""); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "A device&#39;s name has 1 to 100") || !strings.Contains(owner.last, `<details open>`) {
		t.Fatalf("a bad name: %d %.6000s", code, owner.last)
	}
	if code := mark(owner, "00:80:77:12:34:56", "Reception printer", strings.Repeat("x", 1001)); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "Notes have at most 1000") {
		t.Fatalf("long notes: %d", code)
	}
	if code := mark(owner, "00:80:77:12:34:57", "Reception printer", ""); code != http.StatusNotFound {
		t.Fatalf("not found: %d", code)
	}
	if code := mark(person, "00:80:77:12:34:56", "Mine", ""); code != http.StatusForbidden {
		t.Fatalf("a person: %d", code)
	}
	if code := mark(owner, "00:80:77:12:34:56", "Reception printer", "Toner: the cupboard\r\nby the door"); code != http.StatusOK ||
		!strings.Contains(owner.last, "Known (1)") || !strings.Contains(owner.last, "<strong>Unknown (2)</strong>") ||
		strings.Contains(owner.last, "00:80:77:12:34:56") {
		t.Fatalf("marked: %d %.6000s", code, owner.last)
	}
	owner.get(page + "?devices=known")
	if !strings.Contains(owner.last, "<strong>Reception printer</strong>") || !strings.Contains(owner.last, "Toner: the cupboard\nby the door") ||
		!strings.Contains(owner.last, "Known: marked by") || strings.Contains(owner.last, "RF Code") {
		t.Fatalf("known: %.6000s", owner.last)
	}
	owner.get(page + "?devices=computers")
	if !strings.Contains(owner.last, "PC-B</a>") || strings.Contains(owner.last, "Reception printer") {
		t.Fatalf("computers: %.6000s", owner.last)
	}
	if code, body := owner.get(c + "/audit.json"); code != http.StatusOK || !strings.Contains(body, `"network.device"`) ||
		!strings.Contains(body, "Reception printer") {
		t.Fatalf("the audit log: %d %.3000s", code, body)
	}
	owner.get(page + "?devices=known")
	if code, _ := owner.post(page+"/device", url.Values{"mac": {"00:80:77:12:34:56"}, "forget": {"1"}, "devices": {"known"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "<strong>Known (0)</strong>") || !strings.Contains(owner.last, "Unknown (3)") {
		t.Fatalf("forgotten: %d %.6000s", code, owner.last)
	}

	// Another discovery: the printer at another address and without names (its names kept), the day's random
	// addresses the most one discovery saw; a person who sees the network doesn't see B
	at := e.clock.now()
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, random := range []int{5, 1} {
			if err := nets.Found(ctx, tx, acme, office, agentproto.Discovery{Random: random, Devices: []agentproto.Found{
				{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.8"}, Ports: []int{9100, 631}, Names: []agentproto.FoundName{}},
				{MAC: "00:16:3e:10:00:02", IPv4: []string{"192.168.10.21"}, Ports: []int{}, Names: []agentproto.FoundName{}}}},
				at.Add(time.Hour)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO records (company_id, computer_id, site_id, set_at) VALUES ($1, $2, $3, now())`, acme, pcs["A"].id, site)
	d, err := nets.ListDevices(ctx, e.panel.Store, me, acme, office, "", func(pc string) bool { return pc == pcs["A"].id }, 90, at.Add(time.Hour))
	if err != nil || d.All != 3 || d.Hidden != 1 || d.Computers != 0 || d.MaxRandom != 5 || len(d.Random) != nets.RandomDays ||
		d.Random[len(d.Random)-1].Random != 5 {
		t.Fatalf("a person's: %+v %v", d, err)
	}
	printer := d.List[0]
	if printer.MAC != "00:80:77:12:34:56" || strings.Join(printer.IPv4, ",") != "192.168.10.8" || len(printer.Names) != 1 ||
		printer.Maker != "Brother" || !printer.FirstSeen.Equal(at.Truncate(time.Microsecond)) ||
		!printer.LastSeen.Equal(at.Add(time.Hour).Truncate(time.Microsecond)) || printer.Kind != nets.KindPrinter {
		t.Fatalf("the printer: %+v", printer)
	}
}
