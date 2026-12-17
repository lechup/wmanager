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
	"strconv"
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

// A signed network's discovery (v1.4, part 16b): the day's asked at a poll of a computer in it, picked for the best
// computer of the state there (on a cable, on mains, seen there longest), handed in its poll; a refusal or no answer
// in time makes it the next one's; a result checked and kept; an administrator's asked from the network's page, one
// at a time; work nobody did expired after a day.
func TestNetworkWork(t *testing.T) {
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
	query := func(sql string, args ...any) string {
		t.Helper()
		var out string
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&out) }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// Four computers in the office's network: A on a cable on mains, B on Wi-Fi on mains, C on a cable on a battery,
	// D on a cable on mains but not in the state
	pcs := map[string]*fakeAgent{}
	names := []string{"A", "B", "C", "D"}
	for i, n := range names {
		a := newAgent(t, e)
		pcs[n] = a
		spki, _ := x509.MarshalPKIXPublicKey(&a.key.PublicKey)
		exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, $3, $4)`, a.id, acme, spki, "PC-"+n)
		kind := "cable"
		if n == "B" {
			kind = "wifi"
		}
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return nets.Note(ctx, tx, acme, a.id, map[string]any{"adapters": map[string]any{
				"00:16:3e:77:0" + strconv.Itoa(i) + ":01": map[string]any{"kind": kind, "ipv4": []any{"192.168.10." + strconv.Itoa(20+i) + "/24"},
					"gateway": "192.168.10.1", "gateway_mac": "00:16:3e:77:00:01", "ssid": ""}}}, nil, e.clock.now().Add(time.Duration(i)*time.Hour))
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
	owner.post(c+"/sites", url.Values{"name": {"Office"}})
	site := query(`SELECT id::text FROM sites WHERE company_id = $1`, acme)
	owner.get(c + "/network/" + office)
	owner.post(c+"/network/"+office, url.Values{"name": {"Office LAN"}, "site": {site}})

	// A signed state with A, B and C, and the network with discovery on
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	sign := func(serial int64, discovery bool) {
		t.Helper()
		raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
			Company: hex.EncodeToString(h[:]), Admins: 1, Serial: serial, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
			Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pcs["A"].id, Name: "PC-A"}, {ID: pcs["B"].id, Name: "PC-B"},
				{ID: pcs["C"].id, Name: "PC-C"}},
			Networks: []verify.Network{{ID: office, Name: "Office LAN", Site: "Office", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01",
				Discovery: discovery, SNMP: []string{}}},
			Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
		st, err := anna.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	sign(1, false)

	// The agents' polls: in the office's network (A, C and D on a cable), A, B and D on mains
	inNet := map[string]string{"A": ":cable&mains=1", "B": ":wifi&mains=1", "C": ":cable&mains=0", "D": ":cable&mains=1"}
	poll := func(n string, after int64) []agentproto.Work {
		t.Helper()
		p := "/api/agent/v1/poll?lists=1&admins=0&serial=0&level=5&networks=" + office + inNet[n]
		if after >= 0 {
			p += "&work=" + strconv.FormatInt(after, 10)
		}
		a := pcs[n]
		code, out := e.agentCall(http.MethodGet, strings.TrimPrefix(p, "/api/agent/v1/"), a.authorization(http.MethodGet, p, e.clock.now(), nil), nil)
		var got struct {
			Work []agentproto.Work `json:"work"`
		}
		if code != http.StatusOK || jsonv2.Unmarshal(out, &got) != nil {
			t.Fatalf("%s's poll: %d %s", n, code, out)
		}
		return got.Work
	}
	give := func(n, id string, res any) int {
		t.Helper()
		body, _ := jsonv2.Marshal(res)
		p := "/api/agent/v1/work/" + id
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+p, bytes.NewReader(body))
		req.Header.Set("Authorization", pcs[n].authorization(http.MethodPost, p, e.clock.now(), body))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	all := func() {
		t.Helper()
		for _, n := range names {
			poll(n, 1<<40) // in the network now, taking work (none handed: after any seq)
		}
	}
	all()
	poll("B", 0)
	if got := query(`SELECT count(*)::text FROM network_work`); got != "0" {
		t.Fatalf("work without discovery on: %s", got)
	}
	owner.get(c + "/network/" + office)
	if strings.Contains(owner.last, "Discover now") {
		t.Fatal("asked for without discovery on")
	}

	// Discovery on: the day's asked at B's poll, picked for A; D, not in the state, never
	sign(2, true)
	if w := poll("B", 0); len(w) != 0 {
		t.Fatalf("B handed %+v", w)
	}
	if got := query(`SELECT by_day::text || ' ' || status || ' ' || computer_id FROM network_work`); got != "true waiting "+pcs["A"].id {
		t.Fatalf("the day's: %s", got)
	}
	if w := poll("D", 0); len(w) != 0 {
		t.Fatalf("D handed %+v", w)
	}
	w := poll("A", 0)
	if len(w) != 1 || w[0].Kind != agentproto.WorkDiscovery || w[0].Network != office || w[0].Seq <= 0 {
		t.Fatalf("A handed %+v", w)
	}
	if again := poll("A", w[0].Seq); len(again) != 0 {
		t.Fatalf("handed twice: %+v", again)
	}
	owner.get(c + "/network/" + office)
	if !strings.Contains(owner.last, "Asked by the day at") || !strings.Contains(owner.last, "being done by PC-A since") ||
		strings.Contains(owner.last, "Discover now") {
		t.Fatalf("being done: %.6000s", owner.last)
	}

	// A refuses (it did one less than 10 minutes ago): C next (a cable before Wi-Fi), as B's poll picks it
	if code := give("A", w[0].ID, agentproto.WorkResult{Refused: agentproto.RefusedTooSoon}); code != http.StatusOK {
		t.Fatalf("A's refusal: %d", code)
	}
	if code := give("A", w[0].ID, agentproto.WorkResult{Refused: agentproto.RefusedTooSoon}); code != http.StatusNotFound {
		t.Fatalf("A's refusal again: %d", code)
	}
	if got := query(`SELECT cardinality(tried)::text || ' ' || jsonb_array_length(refusals) FROM network_work WHERE id = $1`, w[0].ID); got != "0 1" {
		t.Fatalf("too soon, tried: %s", got) // (for a while only: not picked again within work.GivenEvery)
	}
	poll("B", 0)
	wc := poll("C", 0)
	if len(wc) != 1 || wc[0].ID != w[0].ID || wc[0].Seq <= w[0].Seq {
		t.Fatalf("C handed %+v", wc)
	}
	// A result that isn't one: a device outside the subnet, a port not tried; B, not handed it
	found := agentproto.Discovery{Swept: true, Random: 3, Devices: []agentproto.Found{
		{MAC: "00:80:77:12:34:56", IPv4: []string{"192.168.10.7"}, Ports: []int{9100}, Maker: "Brother",
			Names: []agentproto.FoundName{{Source: agentproto.NameNetBIOS, Name: "PRN"}}},
		{MAC: "00:16:3e:00:00:05", IPv4: []string{"192.168.10.9"}, Ports: []int{}, Names: []agentproto.FoundName{}}}}
	bad := found
	bad.Devices = []agentproto.Found{{MAC: "00:16:3e:00:00:05", IPv4: []string{"10.0.0.9"}, Ports: []int{}, Names: []agentproto.FoundName{}}}
	if code := give("C", wc[0].ID, agentproto.WorkResult{Discovery: &bad}); code != http.StatusBadRequest {
		t.Fatalf("a device elsewhere: %d", code)
	}
	if code := give("C", wc[0].ID, agentproto.WorkResult{Refused: "bored"}); code != http.StatusBadRequest {
		t.Fatalf("a refusal of no kind: %d", code)
	}
	if code := give("B", wc[0].ID, agentproto.WorkResult{Discovery: &found}); code != http.StatusNotFound {
		t.Fatalf("B gives C's work: %d", code)
	}
	if code := give("C", wc[0].ID, agentproto.WorkResult{Discovery: &found}); code != http.StatusOK {
		t.Fatalf("C's result: %d", code)
	}
	if got := query(`SELECT status || ' ' || done_by || ' ' || devices || ' ' || random || ' ' || jsonb_array_length(result->'devices')
	                 FROM network_work WHERE id = $1`, wc[0].ID); got != "done "+pcs["C"].id+" 2 3 2" {
		t.Fatalf("kept: %s", got)
	}
	owner.get(c + "/network/" + office)
	if !strings.Contains(owner.last, "Last discovery: ") || !strings.Contains(owner.last, "by PC-C: 2 devices, 3 random addresses") ||
		!strings.Contains(owner.last, "Discover now") {
		t.Fatalf("done: %.6000s", owner.last)
	}

	// An administrator asks, 10 minutes on (A and C were handed one within the agents' limit, and aren't picked till
	// then): B's poll picks A (a new piece of work); asked twice: refused; a person: never
	e.clock.add(work.GivenEvery)
	all()
	owner.get(c + "/network/" + office)
	name := query(`SELECT name FROM accounts WHERE id = $1`, me)
	if code, _ := owner.post(c+"/network/"+office+"/discover", nil); code != http.StatusOK || !strings.Contains(owner.last, "Discovery asked") ||
		!strings.Contains(owner.last, "by "+name+":") {
		t.Fatalf("asked: %d %.6000s", code, owner.last)
	}
	if code, _ := owner.post(c+"/network/"+office+"/discover", nil); code != http.StatusConflict || !strings.Contains(owner.last, "is waiting, or was asked") {
		t.Fatalf("asked twice: %d", code)
	}
	if code, _ := person.post(c+"/network/"+office+"/discover", nil); code != http.StatusForbidden {
		t.Fatalf("a person asks: %d", code)
	}
	poll("B", 0)
	wa := poll("A", w[0].Seq)
	if len(wa) != 1 || wa[0].ID == w[0].ID {
		t.Fatalf("A handed %+v", wa)
	}
	// A gives nothing back in time: C next (polling first after the quiet quarter: the others' contacts are older
	// than 3 minutes); the page says A didn't answer
	e.clock.add(work.DoWait + time.Second)
	poll("C", 1<<40)
	all()
	wc2 := poll("C", wc[0].Seq)
	if len(wc2) != 1 || wc2[0].ID != wa[0].ID {
		t.Fatalf("C handed %+v", wc2)
	}
	owner.get(c + "/network/" + office)
	if !strings.Contains(owner.last, "PC-A: didn&#39;t answer in time") || !strings.Contains(owner.last, "being done by PC-C") {
		t.Fatalf("no answer: %.6000s", owner.last)
	}
	// C fails, B refuses (isolated): nobody left; a day later, expired, and the day's asked again
	if code := give("C", wc2[0].ID, agentproto.WorkResult{Refused: agentproto.RefusedFailed, Error: "GetIpNetTable: access denied"}); code != http.StatusOK {
		t.Fatalf("C failed: %d", code)
	}
	wb := poll("B", 0)
	if len(wb) != 1 || wb[0].ID != wa[0].ID {
		t.Fatalf("B handed %+v", wb)
	}
	give("B", wb[0].ID, agentproto.WorkResult{Refused: agentproto.RefusedIsolated})
	all()
	if got := query(`SELECT status || ' ' || (computer_id IS NULL)::text || ' ' || jsonb_array_length(refusals) FROM network_work WHERE id = $1`, wa[0].ID); got != "waiting true 3" {
		t.Fatalf("nobody left: %s", got)
	}
	owner.get(c + "/network/" + office)
	if !strings.Contains(owner.last, "waiting for a computer of the state in this network") || !strings.Contains(owner.last, "PC-C: failed (<code>GetIpNetTable: access denied</code>)") ||
		!strings.Contains(owner.last, "PC-B: isolated") || strings.Contains(owner.last, "Discover now") {
		t.Fatalf("nobody left: %.8000s", owner.last)
	}
	for range 4 { // the administrator's session kept (it ends unused for 8 hours)
		e.clock.add(work.Wait / 4)
		owner.get(c + "/network/" + office)
	}
	if !strings.Contains(owner.last, "no computer did it within a day") || !strings.Contains(owner.last, "Discover now") {
		t.Fatalf("expired, on the page: %.8000s", owner.last)
	}
	// Asked again at once (the one nobody did expired first); A's agent no longer takes work (put back before v1.4's
	// part 16b): the next best, C, picked, and no day's asked besides
	if code, _ := owner.post(c+"/network/"+office+"/discover", nil); code != http.StatusOK || !strings.Contains(owner.last, "Discovery asked") {
		t.Fatalf("asked after a day: %d %.6000s", code, owner.last)
	}
	poll("A", -1)
	poll("C", 1<<40)
	poll("B", 100)
	if got := query(`SELECT string_agg(status || ':' || by_day::text, ',' ORDER BY asked_at) FROM network_work`); got != "done:true,expired:false,waiting:false" {
		t.Fatalf("a day later: %s", got)
	}
	if w := poll("C", 0); len(w) != 1 {
		t.Fatalf("C, a day later: %+v", w)
	}
	// The work goes with its network's 90 days
	e.clock.add(nets.Keep + time.Second)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		n, err := nets.PruneWork(ctx, tx, acme, e.clock.now())
		if err == nil && n != 3 {
			t.Errorf("pruned %d", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
