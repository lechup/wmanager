package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
)

// A person's group given ahead (no state has it yet) shows on their rights' page checked, marked as not in the state,
// so that saving the form again keeps it; so do an SSO rule's units the state doesn't have, on the company's page, and
// an API token's, on the page of the tokens.
func TestPlannedGroups(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	e.person(owner, "person@example.com", acme, "person")
	owner.get("/admin")
	person := owner.idOf("person@example.com")
	c := "/c/" + acme

	owner.get(c + "/member/" + person)
	if code, _ := owner.post(c+"/member/"+person, url.Values{"rights": {"data"}, "groups": {"Planned"}}); code != http.StatusOK {
		t.Fatalf("the person's rights: %d", code)
	}
	if !strings.Contains(owner.last, `value="Planned" checked> <code>Planned</code> <span class="muted">(not in the state)</span>`) {
		t.Fatalf("a group given ahead: %.4000s", owner.last)
	}
	if code, _ := owner.post(c+"/member/"+person, url.Values{"rights": {"data"}, "groups": {"Planned"}}); code != http.StatusOK ||
		!strings.Contains(owner.last, `<code>Planned</code> <span class="muted">(not in the state)</span>`) {
		t.Fatalf("saved again: %d", code)
	}

	if err := e.panel.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO sso_connections (company_id, name, issuer, client_id, client_secret,
		                                         groups_claim, mapping, set_at)
		                                         VALUES ($1, 'IdP', 'https://idp.example.com', 'client', 'secret', 'groups', $2, now())`,
			acme, `[{"group":"staff","role":"person","units":["Planned"],"rights":["data"]}]`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, body := owner.get(c + "/sso"); code != http.StatusOK || !strings.Contains(body, "not in the state: Planned") {
		t.Fatalf("the SSO rule's units: %d %.4000s", code, body)
	}

	if err := e.panel.Store.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO api_tokens (company_id, name, hash, rights, all_units, groups, expires, created_at)
		                                         VALUES ($1, 'sync', $2, '{data}', false, '{Planned}', now() + interval '1 day', now())`,
			acme, make([]byte, 32))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, body := owner.get(c + "/tokens"); code != http.StatusOK ||
		!strings.Contains(body, `<code>Planned</code> <span class="muted">(not in the state)</span>`) {
		t.Fatalf("the token's units: %d %.4000s", code, body)
	}
}
