package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/store"
)

// Each computer's own BIOS password in the panel (v1.4, part 33c-3): the computer's page and its record's say which
// ones the server holds, never a password; an administrator shows them (a form), the showing in the
// audit log and marked "to be changed"; a person who isn't an administrator is refused; equipment not enrolled shows
// its own from its record's page.
func TestBIOSPasswordPanel(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	pc, pc2, pc3 := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name)
		                        VALUES ($1, $4, '\x00', 'OFFICE-01'), ($2, $4, '\x00', 'OFFICE-02'), ($3, $4, '\x00', 'OFFICE-03')`, pc, pc2, pc3, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mk := func() agentproto.BIOSPassword {
		p, err := agentproto.NewBIOSPassword()
		if err != nil {
			t.Fatal(err)
		}
		p.Taken = e.clock.now().UTC().Truncate(time.Second)
		return p
	}
	cur, pend, other := mk(), mk(), mk()
	for _, x := range []struct {
		pc string
		in agentproto.BIOSPasswordSend
	}{{pc, agentproto.BIOSPasswordSend{Pending: &cur}}, {pc, agentproto.BIOSPasswordSend{Current: &cur}},
		{pc, agentproto.BIOSPasswordSend{Pending: &pend}}, {pc2, agentproto.BIOSPasswordSend{Pending: &other}},
		{pc2, agentproto.BIOSPasswordSend{Current: &other}}} {
		if _, err := records.TakeBIOSPassword(ctx, e.panel.Store, acme, x.pc, x.in, e.clock.now()); err != nil {
			t.Fatal(err)
		}
	}
	// OFFICE-02 removed: its record, not enrolled, keeps its password
	rec2, _, err := records.Of(ctx, e.panel.Store, me, acme, "", pc2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM computers WHERE id = $1`, pc2)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	page := "/c/" + acme + "/computer/" + pc
	owner.get(page)
	for _, want := range []string{"BIOS password", cur.ID, pend.ID, "Pending", `action="/c/` + acme + `/computer/` + pc + `/bios-password"`} {
		if !strings.Contains(owner.last, want) {
			t.Fatalf("the computer's page lacks %q: %.6000s", want, owner.last)
		}
	}
	if strings.Contains(owner.last, cur.Password) || strings.Contains(owner.last, pend.Password) || strings.Contains(owner.last, "to be changed") {
		t.Fatal("a password on the page, or shown before")
	}
	// None held: said, no form
	owner.get("/c/" + acme + "/computer/" + pc3)
	if !strings.Contains(owner.last, "The server holds no BIOS password of it.") || strings.Contains(owner.last, "/bios-password") {
		t.Fatalf("none held: %.6000s", owner.last)
	}
	if code, _ := owner.post("/c/"+acme+"/computer/"+pc3+"/bios-password", nil); code != http.StatusNotFound {
		t.Fatalf("none held, shown: %d", code)
	}
	// Why the item can't set one (part 33c-4): said, with since when, still none to show
	maker := "maker"
	if _, err := records.TakeBIOSPassword(ctx, e.panel.Store, acme, pc3, agentproto.BIOSPasswordSend{Problem: &maker}, e.clock.now()); err != nil {
		t.Fatal(err)
	}
	owner.get("/c/" + acme + "/computer/" + pc3)
	if !strings.Contains(owner.last, "The server holds no BIOS password of it.") || !strings.Contains(owner.last, "Not a Dell, Lenovo or HP") ||
		!strings.Contains(owner.last, "(said since ") || strings.Contains(owner.last, "/bios-password") {
		t.Fatalf("the problem: %.6000s", owner.last)
	}
	// A person who isn't an administrator: refused
	person.get("/c/" + acme)
	if code, _ := person.post(page+"/bios-password", nil); code != http.StatusForbidden {
		t.Fatalf("shown to a person: %d", code)
	}
	owner.get(page)
	code, body := owner.post(page+"/bios-password", nil)
	if code != http.StatusOK || !strings.Contains(body, cur.Password) || !strings.Contains(body, pend.Password) ||
		!strings.Contains(body, "Try the current one first") || !strings.Contains(body, "audit log") {
		t.Fatalf("shown: %d %.3000s", code, body)
	}
	owner.get("/c/" + acme)
	if !strings.Contains(owner.last, "bios_password.shown") {
		t.Fatal("the showing isn't in the audit log")
	}
	owner.get(page)
	if !strings.Contains(owner.last, ": to be changed") {
		t.Fatalf("shown, not to be changed: %.6000s", owner.last)
	}

	// Equipment not enrolled: from its record's page, by its id
	rp := "/c/" + acme + "/record?id=" + rec2.ID
	owner.get(rp)
	if !strings.Contains(owner.last, other.ID) || !strings.Contains(owner.last, `action="/c/`+acme+`/record/bios-password"`) ||
		strings.Contains(owner.last, other.Password) {
		t.Fatalf("the record's page: %.6000s", owner.last)
	}
	if code, body := owner.post("/c/"+acme+"/record/bios-password", url.Values{"id": {rec2.ID}}); code != http.StatusOK ||
		!strings.Contains(body, other.Password) || strings.Contains(body, "Try the current one first") {
		t.Fatalf("the record's shown: %d %.3000s", code, body)
	}
	for _, id := range []string{"", "nope", "00000000-0000-0000-0000-000000000000"} {
		owner.get(rp)
		if code, _ := owner.post("/c/"+acme+"/record/bios-password", url.Values{"id": {id}}); code != http.StatusNotFound {
			t.Fatalf("record %q: %d", id, code)
		}
	}
	person.get("/c/" + acme)
	if code, _ := person.post("/c/"+acme+"/record/bios-password", url.Values{"id": {rec2.ID}}); code != http.StatusForbidden {
		t.Fatalf("the record's shown to a person: %d", code)
	}
}
