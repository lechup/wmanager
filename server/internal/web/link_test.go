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
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	nets "github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/reach"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/work"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// A network's internet link (v1.4, part 38c-2a): with monitoring on and nothing watched, a computer of the network is
// handed a monitoring of the link alone; its measurement is kept (one without it, or not one, refused), the public
// address the server saw it from noted (through a trusted proxy; an IPv6 one by its /64; none when the request failed,
// for an address that isn't public, nor for a computer in other networks too); the network's page shows the
// measurements, the last day by the hour and the addresses (a person, without the computer their rights don't reach);
// the export has them; they are pruned.
func TestNetworkLink(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	e.panel.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	from := "198.51.100.7" // the site's public address, as the proxy tells it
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
	// A on a cable measures; B, on Wi-Fi, is the one a person's rights reach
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
	// Before a state turns monitoring on: no section, no work
	owner.get(page)
	if strings.Contains(owner.last, `id="link"`) {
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
			Monitoring: true, SNMP: []string{}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, err := anna.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	owner.get(page)
	if !strings.Contains(owner.last, `id="link"`) || !strings.Contains(owner.last, "Not measured yet.") {
		t.Fatalf("monitoring on: %.9000s", owner.last)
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
		req.Header.Set("X-Forwarded-For", from)
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	// The monitoring of the link alone; a result without its measurement, or with one not a measurement, refused; then
	// the hop answering nine pings of ten
	ws := poll()
	if len(ws) != 1 || ws[0].Kind != agentproto.WorkMonitor || len(ws[0].Devices) != 0 {
		t.Fatalf("the monitoring: %+v", ws)
	}
	good := agentproto.Link{Target: agentproto.LinkTargetServer, Hop: "62.179.1.1", Sent: 10, Answered: 9, RTT: 12, RTTMax: 30,
		DNS: agentproto.LinkOK, DNSTime: 4, Request: agentproto.LinkOK, RequestMs: 80}
	bad := good
	bad.Sent = 5
	for _, res := range []agentproto.WorkResult{{}, {Checks: []agentproto.Check{}}, {Link: &bad}} {
		if code := give(ws[0].ID, res); code != http.StatusBadRequest {
			t.Fatalf("%+v: %d", res, code)
		}
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Link: &good}); code != http.StatusOK {
		t.Fatalf("the measurement: %d", code)
	}
	if ws := poll(); len(ws) != 0 {
		t.Fatalf("again within 5 minutes: %+v", ws)
	}
	owner.get(page)
	for _, want := range []string{"<code>62.179.1.1</code>", "9 of 10 (10% lost)", "12 ms (at most 30 ms)", "PC-A</a>",
		"Seen from 198.51.100.7 since", "Last 24 hours: 10% of the pings lost, 12 ms on average.", `width="240"`, "toward the server"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("no %q: %.12000s", want, owner.last)
		}
	}

	// Five minutes on: nothing answered past the router, the name not looked up, the request failed (the link down;
	// the result came another way: its address not noted)
	e.clock.add(work.MonitorEvery)
	from = "192.0.2.1"
	if ws = poll(); len(ws) != 1 || ws[0].Kind != agentproto.WorkMonitor {
		t.Fatalf("the next monitoring: %+v", ws)
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Link: &agentproto.Link{Target: agentproto.LinkTargetPublic, Sent: 10,
		DNS: agentproto.LinkFailed, Request: agentproto.LinkFailed}}); code != http.StatusOK {
		t.Fatalf("the next measurement: %d", code)
	}
	owner.get(page)
	for _, want := range []string{"none answered", "<strong>0 of 10 (100% lost)</strong>", "toward a public address",
		"Last 24 hours: 55% of the pings lost, 12 ms on average.", `class="down"`, "<strong>failed</strong>"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("down: no %q: %.12000s", want, owner.last)
		}
	}

	// The addresses the network is seen from: the same one again only seen later; an IPv6 one (its zone dropped) by its
	// /64, another in that /64 the same; an IPv4 address mapped in IPv6, unmapped; none that isn't public, nor what
	// isn't an address; nor one B gave (its poll told no network, as one telling others too)
	seen := func(pc, a string, after time.Duration) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return nets.SeenAt(ctx, tx, acme, office, pc, a, e.clock.now().Add(after))
		}); err != nil {
			t.Fatal(a, err)
		}
	}
	seen(pcs["A"].id, "198.51.100.7", time.Minute)
	seen(pcs["A"].id, "2001:db8:1:2:a:b:c:d%eth0", 2*time.Minute)
	seen(pcs["A"].id, "2001:db8:1:2:ffff::1", 3*time.Minute)
	seen(pcs["A"].id, "::ffff:203.0.113.9", 4*time.Minute)
	for _, a := range []string{"10.0.0.5", "100.64.1.1", "fe80::1%eth0", "fd00::1", "127.0.0.1", "0.1.2.3", "240.0.0.1", "not an address"} {
		seen(pcs["A"].id, a, 5*time.Minute)
	}
	seen(pcs["B"].id, "192.0.2.9", 5*time.Minute)
	link, err := nets.LinkOf(ctx, e.panel.Store, me, acme, office, nil, e.clock.now())
	if err != nil || len(link.Addresses) != 3 || link.Addresses[0].Address != "203.0.113.9" || link.Addresses[1].Address != "2001:db8:1:2::/64" ||
		!link.Addresses[1].LastSeen.After(link.Addresses[1].FirstSeen) || link.Addresses[2].Address != "198.51.100.7" ||
		!link.Addresses[2].LastSeen.After(link.Addresses[2].FirstSeen.Add(work.MonitorEvery)) || len(link.Checks) != 2 || link.Checks[0].Answered != 0 ||
		link.Checks[0].RTT != -1 || link.Checks[1].Hop != "62.179.1.1" || len(link.Hours) != 24 || link.Day.Sent != 20 || link.Day.Answered != 9 {
		t.Fatalf("the link: %+v %v", link, err)
	}
	owner.get(page)
	if !strings.Contains(owner.last, "Seen from 203.0.113.9 since") || !strings.Contains(owner.last, "Before: from 2001:db8:1:2::/64,") ||
		!strings.Contains(owner.last, "Before: from 198.51.100.7,") {
		t.Fatalf("the addresses: %.12000s", owner.last)
	}
	// One of three hours ago, every ping answered in under a millisecond, the name and the request too: its own bar,
	// its zeros shown as such
	exec(`INSERT INTO link_checks (network_id, company_id, at, computer_id, target, hop, sent, answered, rtt, rtt_max, dns, dns_ms, request, request_ms)
	      VALUES ($1, $2, $3, $4, 'server', '62.179.1.1', 10, 10, 0, 0, 'ok', 0, 'ok', 0)`, office, acme, e.clock.now().Add(-3*time.Hour), pcs["A"].id)
	link, err = nets.LinkOf(ctx, e.panel.Store, me, acme, office, nil, e.clock.now())
	hours := 0
	for _, h := range link.Hours {
		if h.Sent > 0 {
			hours++
		}
	}
	if err != nil || hours < 2 || link.Day.Sent != 30 || link.Day.Answered != 19 || link.Checks[2].RTT != 0 || link.Checks[2].DNSTime != 0 {
		t.Fatalf("three hours ago: %d hours %+v %v", hours, link, err)
	}
	owner.get(page)
	if !strings.Contains(owner.last, "10 of 10 (0% lost)") || !strings.Contains(owner.last, "0 ms (at most 0 ms)") {
		t.Fatalf("the zeros: %.12000s", owner.last)
	}

	// The outages A tells (part 38c-2b): none, or not outages, refused; one of another company's network (an unknown
	// one) left out; its own kept, not judged yet (it lasted to A's contact now, BackMost after its last failure at
	// most); then judged (nobody else trying, the server with internet of its own all along, the office's polls before
	// it only): the link was down
	tell := func(v any) int {
		t.Helper()
		body, _ := jsonv2.Marshal(v)
		op := "/api/agent/v1/outages"
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+op, bytes.NewReader(body))
		req.Header.Set("Authorization", pcs["A"].authorization(http.MethodPost, op, e.clock.now(), body))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	began := e.clock.now().Add(-40 * time.Minute).UTC().Truncate(time.Second)
	outage := agentproto.Outage{From: began, To: began.Add(20 * time.Minute), Fails: 9, Networks: []string{office}}
	for _, v := range []any{map[string]any{"outages": []any{}}, map[string]any{"outages": []agentproto.Outage{{From: began, To: began,
		Fails: 1, Networks: []string{office}}}}, "not JSON"} {
		if code := tell(v); code != http.StatusBadRequest {
			t.Fatalf("%v: %d", v, code)
		}
	}
	other := outage
	other.From, other.To, other.Networks = began.Add(-2*time.Hour), began.Add(-time.Hour), []string{"3fba6824-e7fc-4543-a054-000000000099"}
	if code := tell(map[string]any{"outages": []agentproto.Outage{other, outage}}); code != http.StatusOK {
		t.Fatalf("the outages: %d", code)
	}
	owner.get(page)
	if !strings.Contains(owner.last, "22 min (9 requests failed)") || !strings.Contains(owner.last, "Judged 15 minutes after it ends") ||
		strings.Count(owner.last, "requests failed)") != 1 {
		t.Fatalf("the outage told: %.12000s", owner.last)
	}
	if err := e.panel.Reach.Flush(ctx, e.panel.Store); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO server_reached (began, ended) VALUES ($1, $2)`, began.Add(-time.Hour), e.clock.now())
	if n, err := reach.Judge(ctx, e.panel.Store, e.clock.now().Add(-4*time.Minute), 100, true); err != nil || n != 0 { // not 15 minutes after its end yet
		t.Fatalf("judged early: %d %v", n, err)
	}
	if n, err := reach.Judge(ctx, e.panel.Store, e.clock.now(), 100, true); err != nil || n != 1 {
		t.Fatalf("judged: %d %v", n, err)
	}
	var polled int
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM network_reached WHERE network_id = $1`, office).Scan(&polled)
	}); err != nil || polled == 0 {
		t.Fatalf("the office's polls: %d %v", polled, err)
	}
	owner.get(page)
	if !strings.Contains(owner.last, "<strong>The link was down</strong>") {
		t.Fatalf("the outage judged: %.12000s", owner.last)
	}

	// A person who doesn't see the network: not its link; one whose rights reach B: the link, not the computer that
	// measured it
	owner.get("/admin")
	pid := owner.idOf("person@example.com")
	if _, err := nets.LinkOf(ctx, e.panel.Store, pid, acme, office, func(string) bool { return false }, e.clock.now()); !errors.Is(err, nets.ErrNotFound) {
		t.Fatalf("a person who doesn't see it: %v", err)
	}
	exec(`INSERT INTO member_rights (account_id, company_id, computers, rights) VALUES ($1, $2, $3, '{data}')`,
		pid, acme, []string{pcs["B"].id})
	exec(`INSERT INTO records (company_id, computer_id, site_id, set_at) VALUES ($1, $2, $3, now())`, acme, pcs["B"].id, site)
	if code, body := person.get(page); code != http.StatusOK || !strings.Contains(body, `id="link"`) ||
		!strings.Contains(body, "9 of 10 (10% lost)") || strings.Contains(body, "PC-A") || !strings.Contains(body, "The link was down") {
		t.Fatalf("a person's: %d %.12000s", code, body)
	}

	// The export: the addresses with the network, the measurements a page at a time, for administrators only
	all, err := nets.All(ctx, e.panel.Store, me, acme)
	if err != nil || len(all) != 1 || len(all[0].AddressesAll) != 3 || all[0].AddressesAll[0].Address != "198.51.100.7" {
		t.Fatalf("all: %+v %v", all, err)
	}
	if ls, err := nets.ExportLinkChecks(ctx, e.panel.Store, me, acme, office, time.Time{}, 2); err != nil || len(ls) != 2 ||
		ls[0].RTT != 0 || ls[1].Hop != "62.179.1.1" || ls[1].RTT != 12 || ls[1].Computer != pcs["A"].id {
		t.Fatalf("its measurements: %+v %v", ls, err)
	} else if more, err := nets.ExportLinkChecks(ctx, e.panel.Store, me, acme, office, ls[1].At, 2); err != nil || len(more) != 1 ||
		more[0].Answered != 0 {
		t.Fatalf("its next page: %+v %v", more, err)
	}
	if _, err := nets.ExportLinkChecks(ctx, e.panel.Store, pid, acme, office, time.Time{}, 1); !errors.Is(err, nets.ErrNotAdmin) {
		t.Fatalf("a person's export: %v", err)
	}

	// Pruned before a cut: the measurements before it (the addresses all seen since)
	prune := func(cut time.Time, checks, addresses int64) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			c, a, err := nets.PruneLink(ctx, tx, acme, cut)
			if err == nil && (c != checks || a != addresses) {
				t.Errorf("pruned: %d measurements, %d addresses", c, a)
			}
			if err == nil {
				_, _, err = reach.Prune(ctx, tx, acme, cut)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	prune(e.clock.now().Add(-time.Minute), 2, 0)
	if link, err := nets.LinkOf(ctx, e.panel.Store, me, acme, office, nil, e.clock.now()); err != nil || len(link.Checks) != 1 ||
		link.Checks[0].Answered != 0 || len(link.Addresses) != 3 {
		t.Fatalf("after pruning: %+v %v", link, err)
	}
	// All of it: the section left for an administrator (monitoring on), not for a person (nothing to show them)
	prune(e.clock.now().Add(time.Hour), 1, 3)
	if _, body := owner.get(page); !strings.Contains(body, `id="link"`) || !strings.Contains(body, "Not measured yet.") {
		t.Fatalf("an administrator's, emptied: %.12000s", body)
	}
	if _, body := person.get(page); strings.Contains(body, `id="link"`) {
		t.Fatalf("a person's, emptied: %.12000s", body)
	}
}
