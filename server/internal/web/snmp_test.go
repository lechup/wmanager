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
	"github.com/lechup/wmanager/server/internal/work"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// A watched device's SNMP (v1.4, part 38b-2): an administrator picks one of the network's SNMP secrets for it; a
// monitoring names it only once the device's MAC address is known and while the newest signed state lists it there,
// every 15 minutes (again at once when the last that named it got no read back); the computer given the monitoring,
// and no other, gets the secret's value (secrets?work=), a lost one none; the read given back is kept as the device's
// newest, shown on its page with its supplies, interfaces, disks and uptime, a failed try with its reason.
func TestWatchedSNMP(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	pcs := map[string]*fakeAgent{}
	for i, n := range []string{"A", "B"} {
		a := newAgent(t, e)
		pcs[n] = a
		spki, _ := x509.MarshalPKIXPublicKey(&a.key.PublicKey)
		exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, $3, $4)`, a.id, acme, spki, "PC-"+n)
		now := map[string]any{"adapters": map[string]any{"00:16:3e:10:00:0" + string(rune('1'+i)): map[string]any{"kind": "cable",
			"ipv4": []any{"192.168.10.2" + string(rune('0'+i)) + "/24"}, "gateway": "192.168.10.1", "gateway_mac": "00:16:3e:77:00:01", "ssid": ""}}}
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
	// The state: monitoring on, SNMP's secret SnmpPrinters there; SnmpOther a secret not listed for the network
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	company := hex.EncodeToString(h[:])
	values := map[string]string{"SnmpPrinters": `{"version": "2c", "community": "office-ro"}`, "SnmpOther": `{"version": "2c", "community": "other"}`}
	hashes := map[string]string{}
	var secrets []statements.Secret
	for name, v := range values {
		salt := bytes.Repeat([]byte{byte(len(name))}, verify.SecretSaltSize)
		hashes[name] = verify.SecretHash(company, name, salt, []byte(v))
		secrets = append(secrets, statements.Secret{Name: name, Salt: salt, Value: []byte(v)})
	}
	sign := func(serial int64, snmp []string, listed ...string) {
		t.Helper()
		var computers []verify.Computer
		for _, pc := range listed {
			computers = append(computers, verify.Computer{ID: pcs[pc].id, Name: "PC-" + pc})
		}
		raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
			Company: company, Admins: 1, Serial: serial, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
			Settings: verify.DefaultSettings(), Computers: computers,
			Networks: []verify.Network{{ID: office, Name: "Office LAN", Site: "Office", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01",
				Monitoring: true, SNMP: snmp}},
			Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: hashes})
		st, err := anna.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", secrets); err != nil {
			t.Fatal(err)
		}
	}
	sign(1, []string{"SnmpPrinters"}, "A", "B")
	poll := func(pc string) []agentproto.Work {
		t.Helper()
		p := "/api/agent/v1/poll?lists=1&admins=0&serial=0&level=5&networks=" + office + ":cable&mains=1&work=0"
		code, out := e.agentCall(http.MethodGet, strings.TrimPrefix(p, "/api/agent/v1/"), pcs[pc].authorization(http.MethodGet, p, e.clock.now(), nil), nil)
		var got struct {
			Work []agentproto.Work `json:"work"`
		}
		if code != http.StatusOK || jsonv2.Unmarshal(out, &got) != nil {
			t.Fatalf("%s's poll: %d %s", pc, code, out)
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
	secretsOf := func(pc, query string) (int, []statements.Secret) {
		t.Helper()
		p := "/api/agent/v1/secrets?" + query
		code, out := e.agentCall(http.MethodGet, strings.TrimPrefix(p, "/api/agent/v1/"), pcs[pc].authorization(http.MethodGet, p, e.clock.now(), nil), nil)
		var got struct {
			Secrets []statements.Secret `json:"secrets"`
		}
		if code == http.StatusOK && jsonv2.Unmarshal(out, &got) != nil {
			t.Fatalf("secrets: %s", out)
		}
		return code, got.Secrets
	}

	// A printer watched by its address; its secret picked: one the network doesn't list refused; a person may not
	owner.get(page)
	if code, _ := owner.post(page+"/watch", url.Values{"watch_address": {"192.168.10.7"}, "watch_name": {"Printer"}}); code != http.StatusOK {
		t.Fatalf("watched: %d", code)
	}
	watched, err := nets.ListWatched(ctx, e.panel.Store, me, acme, office, nil)
	if err != nil || len(watched) != 1 {
		t.Fatalf("watched: %+v %v", watched, err)
	}
	printer := watched[0].ID
	dpage := page + "/watched/" + printer
	owner.get(dpage)
	if !strings.Contains(owner.last, `id="snmp"`) || !strings.Contains(owner.last, "Not read over SNMP.") ||
		!strings.Contains(owner.last, `<option value="SnmpPrinters">SnmpPrinters</option>`) || strings.Contains(owner.last, `value="SnmpOther"`) {
		t.Fatalf("the SNMP form: %.9000s", owner.last)
	}
	if code, _ := owner.post(dpage+"/snmp", url.Values{"snmp": {"SnmpOther"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "Not one of the network&#39;s SNMP secrets.") {
		t.Fatalf("another secret: %d %.6000s", code, owner.last)
	}
	person := e.person(owner, "person@example.com", acme, "person")
	person.get(c)
	if code, _ := person.post(dpage+"/snmp", url.Values{"snmp": {"SnmpPrinters"}}); code != http.StatusForbidden {
		t.Fatalf("a person: %d", code)
	}
	// The CSRF token in the header, not in the form: the form is read all the same (the check didn't parse it)
	m := csrfRe.FindStringSubmatch(owner.last)
	if m == nil {
		t.Fatal("no CSRF token on the page")
	}
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+dpage+"/snmp", strings.NewReader(url.Values{"snmp": {"SnmpPrinters"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", m[1])
	if code, _ := owner.do(req); code != http.StatusOK {
		t.Fatalf("the token in the header: %d %.6000s", code, owner.last)
	}
	if got, err := nets.ListWatched(ctx, e.panel.Store, me, acme, office, nil); err != nil || len(got) != 1 || got[0].SNMP != "SnmpPrinters" {
		t.Fatalf("the token in the header: %+v %v", got, err)
	}
	if code, _ := owner.post(dpage+"/snmp", url.Values{"snmp": {"SnmpPrinters"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "<code>SnmpPrinters</code>") || !strings.Contains(owner.last, "Read once its MAC address is known.") ||
		!strings.Contains(owner.last, `<option value="SnmpPrinters" selected>`) {
		t.Fatalf("picked: %d %.9000s", code, owner.last)
	}
	if code, body := owner.get(c + "/audit.json"); code != http.StatusOK || !strings.Contains(body, `"network.watch.snmp"`) {
		t.Fatalf("the audit log: %d %.3000s", code, body)
	}

	// Its MAC address not known: no SNMP in the monitoring (a secret asked for it: none); learned from the checks
	ws := poll("A")
	if len(ws) != 1 || len(ws[0].Devices) != 1 || ws[0].Devices[0].SNMP != "" {
		t.Fatalf("the first monitoring: %+v", ws)
	}
	if code, list := secretsOf("A", "work="+ws[0].ID); code != http.StatusOK || len(list) != 0 {
		t.Fatalf("no secret named: %d %+v", code, list)
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, RTT: 2, MAC: "00:80:77:12:34:56"}}}); code != http.StatusOK {
		t.Fatalf("the checks: %d", code)
	}
	// Five minutes on: named; its value to A, the computer given it, not to B, nor for another work, nor both kinds
	e.clock.add(work.MonitorEvery)
	ws = poll("A")
	if len(ws) != 1 || ws[0].Devices[0] != (agentproto.Watched{ID: printer, Address: "192.168.10.7", MAC: "00:80:77:12:34:56", SNMP: "SnmpPrinters"}) {
		t.Fatalf("the monitoring with SNMP: %+v", ws)
	}
	if code, list := secretsOf("A", "work="+ws[0].ID); code != http.StatusOK || len(list) != 1 || list[0].Name != "SnmpPrinters" ||
		string(list[0].Value) != values["SnmpPrinters"] {
		t.Fatalf("its secret: %d %+v", code, list)
	}
	for pc, q := range map[string]string{"B": "work=" + ws[0].ID, "A": "work=11111111-2222-4333-8444-000000000001"} {
		if code, _ := secretsOf(pc, q); code != http.StatusNotFound {
			t.Fatalf("%s %s: %d", pc, q, code)
		}
	}
	if code, _ := secretsOf("A", "work=x"); code != http.StatusNotFound {
		t.Fatalf("not an id: %d", code)
	}
	if code, _ := secretsOf("A", "work="+ws[0].ID+"&job=x"); code != http.StatusBadRequest {
		t.Fatalf("both: %d", code)
	}
	exec(`UPDATE computers SET lost = 'lock' WHERE id = $1`, pcs["A"].id)
	if code, _ := secretsOf("A", "work="+ws[0].ID); code != http.StatusNotFound {
		t.Fatalf("lost: %d", code)
	}
	exec(`UPDATE computers SET lost = NULL WHERE id = $1`, pcs["A"].id)
	// A read not of the device's own MAC address refused; its read kept and shown
	read := &agentproto.SNMPRead{Uptime: 90061, Interfaces: []agentproto.Interface{{Name: "eth0", Up: true}, {Name: "wlan0"}},
		Supplies: []agentproto.Supply{{Name: "Black Toner", Level: 7, Max: 100}, {Name: "Drum", Level: 60, Max: 100}, {Name: "Waste", Level: -3, Max: -2}},
		Volumes:  []agentproto.Volume{{Name: "/volume1", Size: 4e12, Used: 1e12}}}
	if code := give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, MAC: "00:16:3e:99:00:01", SNMP: read}}}); code != http.StatusBadRequest {
		t.Fatalf("another's read: %d", code)
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, RTT: 1, MAC: "00:80:77:12:34:56", SNMP: read}}}); code != http.StatusOK {
		t.Fatalf("the read: %d", code)
	}
	readAt := e.clock.now()
	owner.get(dpage)
	for _, want := range []string{"<strong>7%</strong>", "<td>Drum</td><td>60%</td>", "some left", "<td>eth0</td><td>up</td>",
		"<td>wlan0</td><td><strong>down</strong></td>", "1.0 TB of 4.0 TB used (25%)", "1 d 1 h 1 min", "Last read"} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("no %q: %.12000s", want, owner.last)
		}
	}
	// A person whose rights reach B (at the network's site): the read, not the secret's name, nor the form
	owner.get("/admin")
	exec(`INSERT INTO member_rights (account_id, company_id, computers, rights) VALUES ($1, $2, $3, '{data}')`,
		owner.idOf("person@example.com"), acme, []string{pcs["B"].id})
	exec(`INSERT INTO records (company_id, computer_id, site_id, set_at) VALUES ($1, $2, $3, now())`, acme, pcs["B"].id, site)
	if code, body := person.get(dpage); code != http.StatusOK || !strings.Contains(body, "Black Toner") || strings.Contains(body, "SnmpPrinters") ||
		strings.Contains(body, `name="snmp"`) {
		t.Fatalf("a person's: %d %.9000s", code, body)
	}
	// Within 15 minutes: not named; 15 minutes after: named, a failure kept with the read before it
	e.clock.add(work.MonitorEvery)
	if ws = poll("A"); len(ws) != 1 || ws[0].Devices[0].SNMP != "" {
		t.Fatalf("within 15 minutes: %+v", ws)
	}
	give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, MAC: "00:80:77:12:34:56"}}})
	e.clock.add(work.MonitorEvery)
	if ws = poll("A"); len(ws) != 1 || ws[0].Devices[0].SNMP != "" {
		t.Fatalf("10 minutes on: %+v", ws)
	}
	give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, MAC: "00:80:77:12:34:56"}}})
	e.clock.add(work.MonitorEvery)
	if ws = poll("A"); len(ws) != 1 || ws[0].Devices[0].SNMP != "SnmpPrinters" {
		t.Fatalf("15 minutes on: %+v", ws)
	}
	give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, MAC: "00:80:77:12:34:56",
		SNMP: &agentproto.SNMPRead{Error: agentproto.SNMPNoAnswer}}}})
	got, err := nets.ListWatched(ctx, e.panel.Store, me, acme, office, nil)
	if err != nil || len(got) != 1 || got[0].SNMPError != agentproto.SNMPNoAnswer || got[0].SNMPRead == nil ||
		got[0].SNMPRead.Uptime != 90061 || got[0].SNMPReadAt.Sub(readAt).Abs() > time.Millisecond ||
		got[0].SNMPAt.Sub(e.clock.now()).Abs() > time.Millisecond {
		t.Fatalf("a failure kept: %+v %v", got, err)
	}
	owner.get(dpage)
	if !strings.Contains(owner.last, "no answer (a wrong community gets none)") || !strings.Contains(owner.last, "Black Toner") {
		t.Fatalf("the failure shown: %.12000s", owner.last)
	}
	// A monitoring that names it and gets nothing back (expired): the next names it again
	e.clock.add(work.MonitorEvery)
	if ws = poll("A"); len(ws) != 1 || ws[0].Devices[0].SNMP != "" {
		t.Fatalf("5 minutes after the failure: %+v", ws)
	}
	give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, MAC: "00:80:77:12:34:56"}}})
	e.clock.add(2 * work.MonitorEvery)
	if ws = poll("A"); len(ws) != 1 || ws[0].Devices[0].SNMP != "SnmpPrinters" {
		t.Fatalf("15 minutes after the failure: %+v", ws)
	}
	e.clock.add(work.MonitorEvery) // not given back: expired
	if ws = poll("A"); len(ws) != 1 || ws[0].Devices[0].SNMP != "SnmpPrinters" {
		t.Fatalf("after one expired: %+v", ws)
	}
	// Its value only while the work is live (past the time to give its checks back: none), to a computer the state
	// lists, while the state lists the secret for the network
	e.clock.add(work.MonitorDoWait)
	if code, _ := secretsOf("A", "work="+ws[0].ID); code != http.StatusNotFound {
		t.Fatalf("past its time: %d", code)
	}
	e.clock.add(-work.MonitorDoWait)
	for _, c := range []struct {
		serial int64
		snmp   []string
		listed []string
		want   int
	}{{2, []string{}, []string{"A", "B"}, 0}, {3, []string{"SnmpPrinters"}, []string{"B"}, 0}, {4, []string{"SnmpPrinters"}, []string{"A", "B"}, 1}} {
		sign(c.serial, c.snmp, c.listed...)
		if code, list := secretsOf("A", "work="+ws[0].ID); code != http.StatusOK || len(list) != c.want {
			t.Fatalf("state %d: %d %+v", c.serial, code, list)
		}
	}
	// Its secret taken away while the monitoring runs: what it gives back isn't kept
	if code, _ := owner.post(dpage+"/snmp", url.Values{"snmp": {""}}); code != http.StatusOK || !strings.Contains(owner.last, "Not read over SNMP.") ||
		strings.Contains(owner.last, "Black Toner") {
		t.Fatalf("none: %d %.9000s", code, owner.last)
	}
	if code := give(ws[0].ID, agentproto.WorkResult{Checks: []agentproto.Check{{ID: printer, Answered: true, MAC: "00:80:77:12:34:56", SNMP: read}}}); code != http.StatusOK {
		t.Fatalf("the read after: %d", code)
	}
	if got, err := nets.ListWatched(ctx, e.panel.Store, me, acme, office, nil); err != nil || got[0].SNMP != "" || got[0].SNMPRead != nil ||
		!got[0].SNMPAt.IsZero() {
		t.Fatalf("not kept: %+v %v", got, err)
	}
	// Picked again, then a state no longer listing it for the network: not named; the page says so, its form keeps it
	if code, _ := owner.post(dpage+"/snmp", url.Values{"snmp": {"SnmpPrinters"}}); code != http.StatusOK {
		t.Fatalf("picked again: %d", code)
	}
	sign(5, []string{}, "A", "B")
	e.clock.add(3 * work.MonitorEvery)
	if ws = poll("A"); len(ws) != 1 || ws[0].Devices[0].SNMP != "" {
		t.Fatalf("no longer listed: %+v", ws)
	}
	owner.get(dpage)
	if !strings.Contains(owner.last, "Not in the signed state&#39;s list for this network") ||
		!strings.Contains(owner.last, `<option value="SnmpPrinters" selected>`) {
		t.Fatalf("not listed: %.9000s", owner.last)
	}
	if code, _ := owner.post(dpage+"/snmp", url.Values{"snmp": {"SnmpPrinters"}}); code != http.StatusOK {
		t.Fatalf("kept, listed no more: %d", code)
	}
	// Its secret taken away: no longer read
	if code, _ := owner.post(dpage+"/snmp", url.Values{"snmp": {""}}); code != http.StatusOK || !strings.Contains(owner.last, "Not read over SNMP.") ||
		strings.Contains(owner.last, "Black Toner") {
		t.Fatalf("none: %d %.9000s", code, owner.last)
	}
	if got, err := nets.ListWatched(ctx, e.panel.Store, me, acme, office, nil); err != nil || got[0].SNMP != "" || got[0].SNMPRead != nil ||
		!got[0].SNMPAt.IsZero() {
		t.Fatalf("forgotten: %+v %v", got, err)
	}
}
