package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/store"
)

// BitLocker's recovery keys in the panel (v1.2, requirement 27): the computer's page lists the keys the server holds
// and those its inventory names that it doesn't; an administrator shows one (a form), the showing in the audit log;
// a person who isn't an administrator is refused a key; the list's filter chooses the computers with a key not on
// the server.
func TestBitLockerKeysPanel(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	pc, pc2 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	const keyA, keyB = "{52809F70-08C8-47BA-8FAC-8F2AA578A221}", "{EFE69284-D802-4BEB-8E6D-ECB8D08485BE}"
	const pw = "000000-111111-222222-333333-444444-555555-666666-000011"
	inv := func(keys ...string) string {
		var drives []string
		for i, k := range keys {
			drives = append(drives, `"`+string(rune('C'+i))+`:": {"protection": "on", "protectors": {"`+k+`": "recovery password"}}`)
		}
		return `{"bitlocker": {` + strings.Join(drives, ", ") + `}}`
	}
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $3, '\x00', 'OFFICE-01'), ($2, $3, '\x00', 'OFFICE-02')`,
				[]any{pc, pc2, acme}},
			// OFFICE-01: C: with the key held, D: protected with a key not held; OFFICE-02: its only key held
			{`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
			  VALUES ($1, $3, now(), now(), $4, '{}', '{}'), ($2, $3, now(), now(), $5, '{}', '{}')`,
				[]any{pc, pc2, acme, inv(keyA, keyB), inv(keyA)}},
		} {
			if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{pc, pc2} {
		if _, err := inventory.TakeBitLockerKeys(ctx, e.panel.Store, computers.Computer{ID: id, Company: acme},
			[]agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: pw}}, nil, e.clock.now(), e.clock.now()); err != nil {
			t.Fatal(err)
		}
	}

	page := "/c/" + acme + "/computer/" + pc
	owner.get(page)
	for _, want := range []string{"BitLocker recovery keys", keyA, keyB, "not on the server", `name="protector" value="` + keyA + `"`} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the computer's page lacks %q: %.4000s", want, owner.last)
		}
	}
	if strings.Contains(owner.last, `value="`+keyB+`"`) || strings.Contains(owner.last, pw) {
		t.Fatal("a form for a key not held, or a key on the page")
	}
	show := page + "/bitlocker-key"
	if code, body := owner.post(show, url.Values{"protector": {keyA}}); code != http.StatusOK || !strings.Contains(body, pw) ||
		!strings.Contains(body, "audit log") {
		t.Fatalf("shown: %d %.2000s", code, body)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "bitlocker.key_shown") {
		t.Fatal("the showing isn't in the audit log")
	}
	owner.get(page) // each form from the page, with its token
	if code, _ := owner.post(show, url.Values{"protector": {keyB}}); code != http.StatusNotFound {
		t.Fatalf("a key not held: %d", code)
	}
	owner.get(page)
	if code, _ := owner.post(show, url.Values{"protector": {"x"}}); code != http.StatusNotFound {
		t.Fatalf("not a key's id: %d", code)
	}
	if code, _ := owner.get(show); code != http.StatusMethodNotAllowed {
		t.Fatalf("shown by a link: %d", code)
	}

	// Without the form's token: refused
	if code, body := owner.post(show, url.Values{"protector": {keyA}, "csrf": {"x"}}); code != http.StatusForbidden || strings.Contains(body, pw) {
		t.Fatalf("without the token: %d", code)
	}
	// Another company's administrator: no such computer there
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Globex"}})
	globex := owner.idOf("Globex")
	owner.post("/admin/member", url.Values{"company": {globex}, "account": {me}, "role": {"admin"}})
	owner.get("/c/" + globex)
	if code, body := owner.post("/c/"+globex+"/computer/"+pc+"/bitlocker-key", url.Values{"protector": {keyA}}); code != http.StatusNotFound ||
		strings.Contains(body, pw) {
		t.Fatalf("under another company: %d", code)
	}
	// A person of the company: no key (the computer's page is for those with the right "data", as before)
	if code, _ := person.get(page); code != http.StatusNotFound {
		t.Fatalf("a person without rights sees the computer: %d", code)
	}
	person.get("/c/" + acme)
	if code, body := person.post(show, url.Values{"protector": {keyA}}); code != http.StatusForbidden || strings.Contains(body, pw) {
		t.Fatalf("a person shown a key: %d", code)
	}

	// The list's filter: OFFICE-01 has a key not on the server, OFFICE-02 none
	owner.get("/c/" + acme + "/inventory?keys=missing")
	if !strings.Contains(owner.last, "OFFICE-01") || strings.Contains(owner.last, "OFFICE-02") {
		t.Fatalf("the filter: %.4000s", owner.last)
	}
	// A protected drive without a recovery password is on the page, as the filter counts it (OFFICE-02 now chosen too)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE inventories SET inventory = $2 WHERE computer_id = $1`, pc2,
			`{"bitlocker": {"C:": {"protection": "on", "protectors": {"{TPM}": "tpm"}}}}`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/computer/" + pc2)
	if !strings.Contains(owner.last, "BitLocker on, but no recovery password") {
		t.Fatalf("a drive without a recovery password: %.4000s", owner.last)
	}
	owner.get("/c/" + acme + "/inventory?keys=missing")
	if !strings.Contains(owner.last, "OFFICE-02") {
		t.Fatal("the filter without OFFICE-02's drive")
	}
}
