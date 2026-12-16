package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
)

// A company closed from the owner's page (v1.3, requirement 26c): only announced, from its date on, its name typed;
// then its members see it closed on their list, without a link, and its pages answer "closed"; the owner can't
// announce it again, but opens it again: it works as before.
func TestClosePanel(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme := owner.idOf("Acme")
	admin := e.person(owner, "admin@example.com", acme, "admin")
	person := e.person(owner, "person@example.com", acme, "person")
	day := func(d int) string { return e.clock.now().UTC().AddDate(0, 0, d).Format(time.DateOnly) }

	owner.get("/admin")
	if code, _ := owner.post("/admin/company/close", url.Values{"company": {acme}, "name": {"Acme"}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "The company&#39;s removal isn&#39;t announced.") {
		t.Fatalf("closed, not announced: %d %.4000s", code, owner.last)
	}
	owner.post("/admin/company/removal", url.Values{"company": {acme}, "close_on": {day(7)}})
	if !strings.Contains(owner.last, "It can be closed from "+day(7)+".") || strings.Contains(owner.last, `action="/admin/company/close"`) {
		t.Fatalf("the owner's page before the date: %.6000s", owner.last)
	}
	if code, _ := owner.post("/admin/company/close", url.Values{"company": {acme}, "name": {"Acme"}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "The company can be closed from its closing date planned on.") {
		t.Fatalf("closed before the date: %d %.4000s", code, owner.last)
	}

	// The date come (the database's day)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE companies SET removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1`, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner.get("/admin")
	if !strings.Contains(owner.last, `action="/admin/company/close"`) || !strings.Contains(owner.last, "Type its name to close it.") {
		t.Fatalf("the owner's page from the date: %.6000s", owner.last)
	}
	if code, _ := owner.post("/admin/company/close", url.Values{"company": {acme}, "name": {"ACME"}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "The name typed isn&#39;t the company&#39;s.") {
		t.Fatalf("another name typed: %d %.4000s", code, owner.last)
	}
	admin.get("/c/" + acme)
	if code, _ := admin.post("/admin/company/close", url.Values{"company": {acme}, "name": {"Acme"}}); code != http.StatusNotFound {
		t.Fatalf("closed by an administrator of the company: %d", code)
	}
	owner.get("/admin")
	if code, _ := owner.post("/admin/company/close", url.Values{"company": {acme}, "name": {"Acme"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "unless opened again before.") || !strings.Contains(owner.last, "Open it again") ||
		strings.Contains(owner.last, "Withdraw the announcement") {
		t.Fatalf("closed: %d %.6000s", code, owner.last)
	}

	// Its members: on their list without a link; its pages (and a form's, a script's) answer "closed"
	person.get("/")
	if !strings.Contains(person.last, "Acme <span class=\"muted\">person</span> <strong>closed; deleted after ") ||
		strings.Contains(person.last, `href="/c/`+acme) {
		t.Fatalf("the list of companies: %.4000s", person.last)
	}
	for _, path := range []string{"/c/" + acme, "/c/" + acme + "/export", "/c/" + acme + "/inventory"} {
		if code, _ := admin.get(path); code != http.StatusGone || !strings.Contains(admin.last, "The owner of the server closed this company") {
			t.Fatalf("%s: %d %.4000s", path, code, admin.last)
		}
	}
	admin.get("/")
	if code, _ := admin.post("/c/"+acme+"/export/keys", nil); code != http.StatusGone {
		t.Fatalf("the keys' export: %d", code)
	}
	if code, body := admin.get("/c/"+acme+"/export", "Content-Type", "application/json"); code != http.StatusGone || body != `{"error":"closed"}` {
		t.Fatalf("a script's: %d %s", code, body)
	}
	// Not a member: as before, not found
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Globex"}})
	other := e.person(owner, "other@example.com", owner.idOf("Globex"), "admin")
	if code, _ := other.get("/c/" + acme); code != http.StatusNotFound {
		t.Fatalf("not a member: %d", code)
	}

	// The owner, not a member: no vouching for it, no member set (and the pages say so)
	if code, _ := owner.get("/c/" + acme + "/passkeys"); code != http.StatusGone {
		t.Fatalf("the owner's vouching: %d", code)
	}
	owner.get("/admin")
	if code, _ := owner.post("/admin/member", url.Values{"company": {acme}, "account": {owner.idOf("person@example.com")}, "role": {"admin"}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "The company is closed: open it again first.") {
		t.Fatalf("a member set: %d %.4000s", code, owner.last)
	}

	// The owner announces nothing more, but opens it again: as before, its announcement gone
	owner.get("/admin")
	if code, _ := owner.post("/admin/company/removal", url.Values{"company": {acme}, "close_on": {day(30)}}); code != http.StatusConflict ||
		!strings.Contains(owner.last, "The company is closed: open it again first.") {
		t.Fatalf("announced when closed: %d %.4000s", code, owner.last)
	}
	if code, _ := owner.post("/admin/company/reopen", url.Values{"company": {acme}}); code != http.StatusOK ||
		strings.Contains(owner.last, "Open it again") || strings.Contains(owner.last, "Removal announced") {
		t.Fatalf("opened again: %d %.6000s", code, owner.last)
	}
	if code, _ := admin.get("/c/" + acme); code != http.StatusOK || strings.Contains(admin.last, "its closing planned for") {
		t.Fatalf("the company's page opened again: %d %.4000s", code, admin.last)
	}

	// The administrators' e-mails, in their words
	if got := Words("en", "notice.removal.closed.subject", "Acme", day(7)); got != "wmanager · Acme: the company is closed" {
		t.Fatalf("the e-mail's subject: %s", got)
	}
	if got := Words("pl", "notice.removal.closed.body", "Acme", day(7)); !strings.Contains(got, "zostaną usunięte po "+day(7)+",") {
		t.Fatalf("the e-mail's body: %s", got)
	}
}
