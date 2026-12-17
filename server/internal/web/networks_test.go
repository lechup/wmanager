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
	person.get(c + "/network/" + office)
	if code, _ := person.post(c+"/network/"+office, url.Values{"name": {"Mine"}}); code != http.StatusForbidden {
		t.Errorf("a person names a network: %d", code)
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
