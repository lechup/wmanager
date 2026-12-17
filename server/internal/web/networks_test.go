package web

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	nets "github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The company's networks in the panel (v1.4): the networks the computers reported, an administrator naming one and
// giving it a site; a person with "data" over a computer whose record is at that site sees it, with their computer
// only, and no form; a network of no computer of theirs isn't theirs to see.
func TestNetworksPanel(t *testing.T) {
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
	personID := owner.idOf("person@example.com")
	pc, pc2 := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	adapter := func(kind, addr, gw, mac, ssid string) map[string]any {
		return map[string]any{"kind": kind, "ipv4": []any{addr}, "gateway": gw, "gateway_mac": mac, "ssid": ssid}
	}
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $3, '\x00', 'OFFICE-01'), ($2, $3, '\x00', 'LAPTOP-02')`,
			pc, pc2, acme); err != nil {
			return err
		}
		at := e.clock.now()
		return errorsJoin(
			nets.Note(ctx, tx, acme, pc, map[string]any{"adapters": map[string]any{
				"00:16:3e:77:01:01": adapter("cable", "192.168.10.20/24", "192.168.10.1", "00:16:3e:77:00:01", "")}}, nil, at),
			nets.Note(ctx, tx, acme, pc2, map[string]any{"adapters": map[string]any{
				"00:16:3e:77:02:01": adapter("wifi", "192.168.10.30/24", "192.168.10.1", "00:16:3e:77:00:01", "Biuro")}}, nil, at),
			nets.Note(ctx, tx, acme, pc2, map[string]any{"adapters": map[string]any{
				"00:16:3e:77:02:01": adapter("wifi", "192.168.1.30/24", "192.168.1.1", "00:16:3e:77:00:02", "Dom")}}, nil, at.Add(time.Hour)))
	}); err != nil {
		t.Fatal(err)
	}
	// A signed state naming both computers, so a person's rights reach them
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: hex.EncodeToString(h[:]), Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: pc, Name: "OFFICE-01", Groups: []string{"office"}},
			{ID: pc2, Name: "LAPTOP-02", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}

	c := "/c/" + acme
	owner.get(c)
	if !strings.Contains(owner.last, c+"/networks") {
		t.Fatal("the company page doesn't link the networks")
	}
	owner.get(c + "/networks")
	if !strings.Contains(owner.last, "192.168.10.0/24") || !strings.Contains(owner.last, "00:16:3e:77:00:01") ||
		!strings.Contains(owner.last, "Biuro") || !strings.Contains(owner.last, "likely a home") ||
		strings.Index(owner.last, "192.168.10.0/24") > strings.Index(owner.last, "192.168.1.0/24") {
		t.Fatalf("the networks: %.4000s", owner.last)
	}
	list, err := nets.List(ctx, e.panel.Store, me, acme, nil)
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	office, home := list[0].ID, list[1].ID

	// The administrator names the office's network and gives it the office's site
	owner.post(c+"/sites", url.Values{"name": {"Kraków office"}})
	var site string
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id FROM sites WHERE company_id = $1`, acme).Scan(&site)
	}); err != nil {
		t.Fatal(err)
	}
	owner.get(c + "/network/" + office)
	if !strings.Contains(owner.last, `name="site"`) || !strings.Contains(owner.last, "OFFICE-01") || !strings.Contains(owner.last, "LAPTOP-02") {
		t.Fatalf("the network's page: %.4000s", owner.last)
	}
	if code, _ := owner.post(c+"/network/"+office, url.Values{"name": {strings.Repeat("x", 101)}, "site": {site}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "at most 100 characters") || !strings.Contains(owner.last, `value="`+strings.Repeat("x", 101)+`"`) {
		t.Fatalf("a name too long: %d", code)
	}
	owner.get(c + "/network/" + office)
	if code, _ := owner.post(c+"/network/"+office, url.Values{"name": {"Kraków, office"}, "site": {site}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "Saved.") || !strings.Contains(owner.last, "<h1>Kraków, office</h1>") {
		t.Fatalf("the network named: %d %.3000s", code, owner.last)
	}

	// A person with "data" over OFFICE-01, whose record is at the site: the office's network, OFFICE-01 alone
	owner.get(c + "/member/" + personID)
	if code, _ := owner.post(c+"/member/"+personID, url.Values{"rights": {"data"}, "computers": {pc}}); code != http.StatusOK {
		t.Fatalf("the person's rights: %d", code)
	}
	person.get(c + "/networks")
	if strings.Contains(person.last, "192.168.10.0/24") {
		t.Fatal("a site's network seen without a computer's record there")
	}
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO records (company_id, computer_id, site_id, set_at) VALUES ($1, $2, $3, now())`, acme, pc, site)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	person.get(c + "/networks")
	if !strings.Contains(person.last, "Kraków, office") || strings.Contains(person.last, "192.168.1.0/24") {
		t.Fatalf("the person's networks: %.3000s", person.last)
	}
	person.get(c + "/network/" + office)
	if !strings.Contains(person.last, "OFFICE-01") || strings.Contains(person.last, "LAPTOP-02") || strings.Contains(person.last, `name="site"`) ||
		!strings.Contains(person.last, "outside your rights: 1.") {
		t.Fatalf("the person's network: %.4000s", person.last)
	}
	if code, _ := person.get(c + "/network/" + home); code != http.StatusNotFound {
		t.Errorf("a network of no computer of theirs: %d", code)
	}
	// The computers whose last poll said they were in it (part 2e): both for the administrator, through a cable on
	// mains and Wi-Fi on a battery; the person's own only
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET networks_now = jsonb_build_array(jsonb_build_object('id', $3::text, 'cable', id = $1)),
		                        on_mains = (id = $1), last_contact = $4 WHERE id IN ($1, $2)`, pc, pc2, office, e.clock.now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get(c + "/network/" + office)
	if i := strings.Index(owner.last, "Computers in it now"); i < 0 || !strings.Contains(owner.last[i:], "OFFICE-01</a></td>\n<td>cable</td><td>mains</td>") ||
		!strings.Contains(owner.last[i:], "LAPTOP-02</a></td>\n<td>Wi-Fi</td><td>battery</td>") {
		t.Fatalf("in it now: %.6000s", owner.last)
	}
	person.get(c + "/network/" + office)
	if i := strings.Index(person.last, "Computers in it now"); i < 0 || !strings.Contains(person.last[i:], "OFFICE-01") ||
		strings.Contains(person.last, "LAPTOP-02") || !strings.Contains(person.last, "Computers in it now outside your rights: 1.") {
		t.Fatalf("in it now, the person's: %.6000s", person.last)
	}
	// LAPTOP-02 stopped polling (asleep): not in it now; it claims home's network, which has no site: not shown
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET last_contact = $2, networks_now = networks_now || jsonb_build_array(jsonb_build_object('id', $3::text, 'cable', false))
		                        WHERE id = $1`, pc2, e.clock.now().Add(-nets.InWithin-time.Second), home)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get(c + "/network/" + office)
	if i := strings.Index(owner.last, "Computers in it now"); i < 0 || !strings.Contains(owner.last[i:], "OFFICE-01") || strings.Contains(owner.last[i:], "LAPTOP-02") {
		t.Fatalf("one asleep: %.6000s", owner.last)
	}
	owner.get(c + "/network/" + home)
	if strings.Contains(owner.last, "Computers in it now") {
		t.Error("in it now for a network without a site")
	}
	person.get(c + "/network/" + office)
	if code, _ := person.post(c+"/network/"+office, url.Values{"name": {"Mine"}}); code != http.StatusForbidden {
		t.Errorf("a person names a network: %d", code)
	}

	// The next state (part 2d): offered once every computer takes networks; the office's network put in with its work
	// and an SNMP secret, listed as in the next state; its site's name changed since, said; taken out; a network without
	// a site never; a person never
	owner.get(c + "/network/" + office)
	if !strings.Contains(owner.last, "2 of 2 computers have an agent that") || strings.Contains(owner.last, `name="discovery"`) {
		t.Fatalf("offered to old agents: %.4000s", owner.last)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE computers SET state_level = $1 WHERE company_id = $2`, verify.NetworksLevel, acme)
	seen := func() string { return seenRe.FindStringSubmatch(owner.last)[1] }
	owner.get(c + "/state/secrets")
	owner.post(c+"/state/secrets/add", url.Values{"seen": {seen()}, "name": {"SnmpPrinters"}})
	owner.get(c + "/network/" + office)
	if !strings.Contains(owner.last, `name="discovery"`) || !strings.Contains(owner.last, "Not in the newest signed state.") ||
		!strings.Contains(owner.last, `value="SnmpPrinters"`) {
		t.Fatalf("the network's state section: %.5000s", owner.last)
	}
	if code, _ := owner.post(c+"/network/"+office+"/state", url.Values{"seen": {seen()}, "discovery": {"1"}, "wake": {"1"}, "snmp": {"SnmpPrinters"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "In the next state: Kraków, office · Kraków office · Discovery · Waking computers · SNMP secrets: <code>SnmpPrinters</code>") ||
		!strings.Contains(owner.last, "Saved.") {
		t.Fatalf("put into the next state: %d %.5000s", code, owner.last)
	}
	n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
	if err != nil || len(n.Draft.Networks) != 1 {
		t.Fatalf("the draft: %v %+v", err, n.Draft.Networks)
	}
	if got := n.Draft.Networks[0]; got.ID != office || got.Name != "Kraków, office" || got.Site != "Kraków office" || got.Subnet != "192.168.10.0/24" ||
		got.GatewayMAC != "00:16:3e:77:00:01" || !got.Discovery || got.Monitoring || !got.Wake || strings.Join(got.SNMP, ",") != "SnmpPrinters" {
		t.Fatalf("the draft: %v %+v", err, n.Draft.Networks)
	}
	owner.get(c + "/networks")
	if !strings.Contains(owner.last, "in the next state") {
		t.Fatalf("the list: %.4000s", owner.last)
	}
	owner.get(c + "/state")
	if !strings.Contains(owner.last, "<code>192.168.10.0/24</code> · <code>00:16:3e:77:00:01</code> · Discovery · Waking computers") {
		t.Fatalf("the state's page: %.6000s", owner.last)
	}
	owner.get(c + "/state/secrets")
	if !strings.Contains(owner.last, "SNMP in the network Kraków, office") {
		t.Fatalf("the secrets' page: %.5000s", owner.last)
	}
	owner.get(c + "/network/" + office)
	if code, _ := owner.post(c+"/network/"+office, url.Values{"name": {"Kraków, office"}, "site": {""}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "take it out of the next state before taking its site away") {
		t.Fatalf("its site taken while in the next state: %d", code)
	}
	owner.post(c+"/network/"+office, url.Values{"name": {"Kraków, main office"}, "site": {site}})
	if !strings.Contains(owner.last, "The next state names it as it was then") {
		t.Fatalf("renamed since: %.5000s", owner.last)
	}
	stale := seen()
	owner.post(c+"/state/secrets/add", url.Values{"seen": {stale}, "name": {"Other"}})
	owner.get(c + "/network/" + office)
	if code, _ := owner.post(c+"/network/"+office+"/state", url.Values{"seen": {stale}, "monitoring": {"1"}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, `name="monitoring" value="1" checked`) || strings.Contains(owner.last, `name="discovery" value="1" checked`) {
		t.Fatalf("refused, the choices kept: %d %.6000s", code, owner.last)
	}
	owner.get(c + "/state")
	if code, _ := owner.post(c+"/network/"+office+"/state", url.Values{"seen": {seen()}, "remove": {"1"}, "from": {"state"}}); code != http.StatusOK ||
		strings.Contains(owner.last, "<code>192.168.10.0/24</code>") || !strings.Contains(owner.last, "<h1>The next state") {
		t.Fatalf("taken out from the state's page: %d %.3000s", code, owner.last)
	}
	owner.get(c + "/network/" + office)
	if code, _ := owner.post(c+"/network/"+office+"/state", url.Values{"seen": {seen()}, "remove": {"1"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "The next state doesn&#39;t have this network.") {
		t.Fatalf("taken out twice: %d", code)
	}
	owner.get(c + "/network/" + home)
	if code, _ := owner.post(c+"/network/"+home+"/state", url.Values{"discovery": {"1"}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "Give the network a site first") {
		t.Fatalf("a home network into the state: %d", code)
	}
	person.get(c + "/network/" + office)
	if strings.Contains(person.last, "In the signed state") {
		t.Error("a person sees the state's section")
	}
	if code, _ := person.post(c+"/network/"+office+"/state", url.Values{"discovery": {"1"}}); code != http.StatusForbidden {
		t.Errorf("a person puts a network into the state: %d", code)
	}
}

func errorsJoin(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
