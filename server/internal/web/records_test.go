package web

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The hardware records in the panel (v1.3, requirement 35): an administrator adds a site, an employee and the record
// of a computer, which its page shows; an employee's Windows account can't be the state's administrator account; a
// person with "data" for the computer sees its record (the employee's name too) but no form, no other record, no
// employees; nobody but an administrator changes anything.
func TestRecordsPanel(t *testing.T) {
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
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $3, '\x00', 'OFFICE-01'), ($2, $3, '\x00', 'OFFICE-02')`,
			pc, pc2, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		                        VALUES ($1, $2, now(), now(), $3, '{}', '{}')`, pc, acme,
			`{"system": {"serial": "PF3ABC12", "model": "ThinkPad T14"}, "last_user": "OFFICE-01\\anowak"}`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// A signed state naming both computers, with its administrator account
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, e.clock.now())
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	settings := verify.DefaultSettings()
	settings.AdminAccount = "wmadmin"
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: e.clock.now().UTC().Truncate(time.Second),
		Company: hex.EncodeToString(h[:]), Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: settings, Computers: []verify.Computer{{ID: pc, Name: "OFFICE-01", Groups: []string{"office"}}, {ID: pc2, Name: "OFFICE-02", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}

	c := "/c/" + acme
	owner.get(c + "/records")
	if !strings.Contains(owner.last, "Computers without a record") || !strings.Contains(owner.last, "/record?computer="+pc) {
		t.Fatalf("the records page: %.4000s", owner.last)
	}
	owner.get(c + "/sites")
	if code, _ := owner.post(c+"/sites", url.Values{"name": {"Kraków office"}}); code != http.StatusOK || !strings.Contains(owner.last, `value="Kraków office"`) {
		t.Fatalf("a site: %d %.3000s", code, owner.last)
	}
	site := regexp.MustCompile(`name="id" value="([0-9a-f-]{36})"`).FindStringSubmatch(owner.last)[1]

	// An employee: the state's administrator account refused as theirs
	owner.get(c + "/employee/new")
	if code, _ := owner.post(c+"/employee/new", url.Values{"name": {"Jan Kowalski"}, "account": {"WMADMIN"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "the Windows account (up to 20 letters") {
		t.Fatalf("the administrator account as an employee's: %d %.3000s", code, owner.last)
	}
	if code, _ := owner.post(c+"/employee/new", url.Values{"name": {"Jan Kowalski"}, "account": {"jkowalski"}, "site": {site},
		"joined": {"2026-01-05"}}); code != http.StatusOK || !strings.Contains(owner.last, "Saved.") {
		t.Fatalf("an employee: %d %.3000s", code, owner.last)
	}
	jan := regexp.MustCompile(`/employee/([0-9a-f-]{36})`).FindStringSubmatch(owner.last)[1]

	// The record of OFFICE-01, assigned to Jan: the inventory's serial number; the last user isn't Jan's account
	owner.get(c + "/record?computer=" + pc)
	if code, _ := owner.post(c+"/record", url.Values{"computer": {pc}, "employee": {jan}, "site": {site}, "asset_tag": {"IT-0042"},
		"warranty": {"2028-03-01"}, "purchased": {"bad"}}); code != http.StatusBadRequest || !strings.Contains(owner.last, "the purchase date") {
		t.Fatalf("a bad date: %d %.3000s", code, owner.last)
	}
	if code, _ := owner.post(c+"/record", url.Values{"computer": {pc}, "employee": {jan}, "site": {site}, "asset_tag": {"IT-0042"},
		"warranty": {"2028-03-01"}}); code != http.StatusOK || !strings.Contains(owner.last, "PF3ABC12") || !strings.Contains(owner.last, "Who had it") {
		t.Fatalf("the record: %d %.3000s", code, owner.last)
	}
	owner.get(c + "/records")
	for _, want := range []string{"OFFICE-01", "Jan Kowalski", "Kraków office", "IT-0042", "2028-03-01", "last signed in: OFFICE-01\\anowak"} {
		if !strings.Contains(owner.last, want) {
			t.Errorf("the records page lacks %q", want)
		}
	}
	owner.get(c + "/computer/" + pc)
	if !strings.Contains(owner.last, "Assigned to <strong>Jan Kowalski</strong>") || !strings.Contains(owner.last, "not the employee&#39;s Windows account") {
		t.Errorf("the computer's page: %.3000s", owner.last)
	}
	owner.get(c)
	if !strings.Contains(owner.last, "record.set") || !strings.Contains(owner.last, "employee.set") || strings.Contains(owner.last, "IT-0042") {
		t.Errorf("the audit log: what changed, not the values")
	}

	// A person with "data" for OFFICE-01: its record, read only; nothing else
	owner.get(c + "/member/" + personID)
	if code, _ := owner.post(c+"/member/"+personID, url.Values{"rights": {"data"}, "computers": {pc}}); code != http.StatusOK {
		t.Fatalf("the person's rights: %d", code)
	}
	person.get(c + "/records")
	if !strings.Contains(person.last, "OFFICE-01") || !strings.Contains(person.last, "Jan Kowalski") || strings.Contains(person.last, "/employees") ||
		strings.Contains(person.last, "Computers without a record") {
		t.Errorf("the person's records: %.3000s", person.last)
	}
	person.get(c + "/record?computer=" + pc)
	if !strings.Contains(person.last, "IT-0042") || strings.Contains(person.last, `name="asset_tag"`) {
		t.Errorf("the person's record: %.3000s", person.last)
	}
	for _, path := range []string{c + "/employees", c + "/employee/" + jan, c + "/sites"} {
		if code, _ := person.get(path); code != http.StatusForbidden {
			t.Errorf("a person's %s: %d", path, code)
		}
	}
	if code, _ := person.get(c + "/record?computer=" + pc2); code != http.StatusNotFound {
		t.Errorf("a record out of the person's units: %d", code)
	}
	person.get(c + "/records")
	if code, _ := person.post(c+"/record", url.Values{"computer": {pc2}}); code != http.StatusForbidden {
		t.Errorf("a person's record: %d", code)
	}
}
