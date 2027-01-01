package web

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/sso/ssotest"
	"github.com/lechup/wmanager/server/internal/store"
)

// An employee of a company with an SSO connection of its own (v1.5, part 44d-3, decided 2027-01-01): the invitation's
// page, signed out, signs in through it; the account of SSO's made though the groups give it no role, the home page
// leads back to the invitation, accepted; the employee's own page opens, the company requiring SSO too, and nothing
// else of the company's. An e-mail outside the connection's domains is told the administrator corrects it; the
// provider's e-mail another than the invitation's is refused.
func TestEmployeeSSO(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	p := ssotest.New(t, "wmanager", "s3cret")
	p.Now = e.clock.now
	e.panel.LokiClient, e.panel.PrivateTargets, e.panel.PublicURL = p.Client(), true, "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	owner.get("/c/" + acme + "/sso")
	if code, body := owner.post("/c/"+acme+"/sso", url.Values{"name": {"IdP"}, "issuer": {p.Issuer}, "client_id": {"wmanager"},
		"client_secret": {"s3cret"}, "mfa_amr": {"mfa"}, "rule0_group": {"wm-admins"}, "rule0_role": {"admin"}}); code != http.StatusOK {
		t.Fatalf("the connection: %d %.3000s", code, body)
	}
	owner.post("/c/"+acme+"/sso/domain", url.Values{"domain": {"acme.example"}})
	owner.get("/admin/sso")
	owner.post("/admin/sso/approve", url.Values{"domain": {"acme.example"}})

	str := func(sql string, args ...any) string {
		t.Helper()
		var s string
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&s) }); err != nil {
			t.Fatal(err)
		}
		return s
	}
	employee := func(name, email string) string {
		t.Helper()
		return str(`INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, $2, $3, now()) RETURNING id::text`, acme, name, email)
	}
	invite := func(emp string) string {
		t.Helper()
		owner.post("/c/"+acme+"/employee/"+emp+"/invite", nil)
		m := inviteRe.FindStringSubmatch(owner.last)
		if m == nil {
			t.Fatalf("no link: %.4000s", owner.last)
		}
		return "/invite/" + m[1]
	}
	goLink := regexp.MustCompile(`<a id="go" href="([^"]+)"`)
	// the invitation's sign-in, the provider giving these claims: the callback's answer
	signIn := func(b *browser, link string, claims map[string]any) (int, string) {
		t.Helper()
		code, body := b.post(link+"/sso", nil)
		m := goLink.FindStringSubmatch(body)
		if code != http.StatusOK || m == nil {
			t.Fatalf("the way to the provider: %d %.3000s", code, body)
		}
		cb, _ := url.Parse(p.Authorize(t, html.UnescapeString(m[1]), claims))
		return b.get(cb.Path + "?" + cb.RawQuery)
	}

	eva := employee("Eva", "eva@acme.example")
	link := invite(eva)
	b := e.browser()
	if b.get(link); !strings.Contains(b.last, "Sign in with IdP") || !strings.Contains(b.last, `action="`+link+`/sso"`) ||
		strings.Contains(b.last, "passkey.js") || strings.Contains(b.last, "has no account of") {
		t.Fatalf("the page: %.4000s", b.last)
	}
	// The provider's e-mail another than the invitation's: refused, no account
	if code, body := signIn(b, link, map[string]any{"sub": "s-bob", "email": "bob@acme.example", "groups": []string{"staff"}, "amr": []string{"mfa"}}); code != http.StatusForbidden ||
		!strings.Contains(body, "another e-mail than the invitation") || str(`SELECT count(*)::text FROM accounts WHERE email = 'bob@acme.example'`) != "0" {
		t.Fatalf("another e-mail: %d %.3000s", code, body)
	}
	// Hers: signed in (her provider's second factor), the home page leading back to the invitation, accepted
	code, body := signIn(b, link, map[string]any{"sub": "s-eva", "email": "eva@acme.example", "groups": []string{"staff"}, "amr": []string{"mfa"}})
	if m := goLink.FindStringSubmatch(body); code != http.StatusOK || m == nil || m[1] != "/" {
		t.Fatalf("signed in: %d %.3000s", code, body)
	}
	if b.get("/"); !strings.Contains(b.last, `href="`+link+`"`) {
		t.Fatalf("the home page: %.4000s", b.last)
	}
	if b.get(link); !strings.Contains(b.last, `action="`+link+`"`) {
		t.Fatalf("the invitation, signed in: %.4000s", b.last)
	}
	if code, _ := b.post(link, nil); code != http.StatusOK || str(`SELECT count(*)::text FROM employee_accounts b JOIN accounts a ON a.id = b.account_id
	                                                               WHERE b.employee_id = $1 AND a.sso AND a.email = 'eva@acme.example'`, eva) != "1" {
		t.Fatalf("accepted: %d %.3000s", code, b.last)
	}
	own := "/c/" + acme + "/statistics/me"
	if code, _ := b.get(own); code != http.StatusOK {
		t.Fatalf("her own page: %d %.3000s", code, b.last)
	}
	if code, _ := b.get("/c/" + acme); code != http.StatusNotFound {
		t.Fatalf("the company's page: %d", code)
	}
	// The company requiring SSO: her session, from its connection, opens her page still; signed in again, the account
	// with no membership kept (bound)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE companies SET sso_required = true WHERE id = $1`, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, _ := b.get(own); code != http.StatusOK {
		t.Fatalf("her own page, SSO required: %d %.3000s", code, b.last)
	}
	again := e.browser()
	ssoSignInAs(t, again, p, "eva@acme.example", "s-eva", "staff")
	if code, _ := again.get(own); code != http.StatusOK {
		t.Fatalf("signed in again: %d %.3000s", code, again.last)
	}

	// An e-mail outside the connection's domains: told the administrator corrects it, no sign-in
	ola := employee("Ola", "ola@private.example")
	link = invite(ola)
	fresh := e.browser()
	if fresh.get(link); !strings.Contains(fresh.last, "is outside the e-mail domains IdP signs in") || strings.Contains(fresh.last, "/sso\"") {
		t.Fatalf("outside the domains: %.4000s", fresh.last)
	}
	if code, body := fresh.post(link+"/sso", nil); code != http.StatusBadRequest || strings.Count(body, "is outside the e-mail domains IdP signs in") != 1 {
		t.Fatalf("outside the domains, begun: %d %.3000s", code, body)
	}
	// A domain asked for but not approved by the owner yet: outside them still
	owner.post("/c/"+acme+"/sso/domain", url.Values{"domain": {"asked.example"}})
	link = invite(employee("Iza", "iza@asked.example"))
	if fresh.get(link); !strings.Contains(fresh.last, "is outside the e-mail domains IdP signs in") {
		t.Fatalf("a domain not approved: %.4000s", fresh.last)
	}
	// An e-mail with an account already: its page says to sign in, no sign-in by the invitation; a link not good
	ann := employee("Ann", "eva@acme.example")
	link = invite(ann)
	if fresh.get(link); !strings.Contains(fresh.last, "Sign in as eva@acme.example") || strings.Contains(fresh.last, "Sign in with IdP") {
		t.Fatalf("an account already: %.4000s", fresh.last)
	}
	if code, _ := fresh.post(link+"/sso", nil); code != http.StatusConflict {
		t.Fatalf("an account already, begun: %d", code)
	}
	if code, _ := fresh.post("/invite/"+strings.Repeat("A", 43)+"/sso", nil); code != http.StatusNotFound {
		t.Fatalf("no invitation: %d", code)
	}

	// A company requiring SSO with no connection of its own (the owner's covering it): no passkey alone is made for
	// its employees (it would never open it), nor an invitation taken by a sign-in that doesn't open it
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Beta"}})
	beta := owner.idOf("Beta")
	owner.post("/admin/member", url.Values{"company": {beta}, "account": {me}, "role": {"admin"}})
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE companies SET sso_required = true WHERE id = $1`, beta)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	inviteIn := func(company, emp string) string {
		t.Helper()
		owner.post("/c/"+company+"/employee/"+emp+"/invite", nil)
		m := inviteRe.FindStringSubmatch(owner.last)
		if m == nil {
			t.Fatalf("no link: %.4000s", owner.last)
		}
		return "/invite/" + m[1]
	}
	link = inviteIn(beta, str(`INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, 'Nia', 'nia@example.com', now()) RETURNING id::text`, beta))
	if fresh.get(link); !strings.Contains(fresh.last, "opens only to a sign-in through its SSO") || strings.Contains(fresh.last, "passkey.js") {
		t.Fatalf("a company requiring SSO, no passkey alone: %.4000s", fresh.last)
	}
	if code, _ := fresh.postJSON(link+"/passkey/begin?for=new", "", nil); code != http.StatusConflict {
		t.Fatalf("its passkey begun: %d", code)
	}
	pat := e.person(owner, "pat@example.com", acme, "person") // a password's and the panel's second factor
	link = inviteIn(beta, str(`INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, 'Pat', 'pat@example.com', now()) RETURNING id::text`, beta))
	pat.get(link)
	if code, body := pat.post(link, nil); code != http.StatusConflict || !strings.Contains(body, "opens only to a sign-in through its SSO") ||
		str(`SELECT count(*)::text FROM employee_accounts b JOIN accounts a ON a.id = b.account_id WHERE a.email = 'pat@example.com'`) != "0" {
		t.Fatalf("taken by a password's sign-in: %d %.3000s", code, body)
	}
}
