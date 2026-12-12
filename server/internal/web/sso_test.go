package web

import (
	"encoding/json/v2"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/internal/auth/authtest"
	"github.com/lechup/wmanager/server/internal/sso/ssotest"
)

// The SSO pages (v1.3, requirement 20): a company's administrators set its connection (the issuer's discovery read,
// the secret never shown) and ask for a domain; the owner sets theirs, its rules naming companies, and approves the
// company's domain; a person sees no such page.
func TestSSOPages(t *testing.T) {
	e := setup(t)
	var issuer string
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realms/acme/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.MarshalWrite(w, map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token",
			"jwks_uri": issuer + "/certs"})
	}))
	defer idp.Close()
	issuer = idp.URL + "/realms/acme"
	e.panel.LokiClient, e.panel.PrivateTargets, e.panel.PublicURL = idp.Client(), true, "https://wm.example.com"

	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	c := "/c/" + acme + "/sso"

	if code, body := owner.get(c); code != http.StatusOK || !strings.Contains(body, "https://wm.example.com/signin/sso/callback") ||
		!strings.Contains(body, `name="rule2_group"`) {
		t.Fatalf("the page: %d %.3000s", code, body)
	}
	form := url.Values{"name": {"Keycloak"}, "issuer": {issuer}, "client_id": {"wmanager"}, "client_secret": {"s3cret-value"},
		"groups_claim": {"groups"}, "mfa_amr": {"otp, mfa"}, "rule0_group": {"wm-admins"}, "rule0_role": {"admin"},
		"rule1_group": {"helpdesk"}, "rule1_role": {"person"}, "rule1_units": {"office, hq"}, "rule1_rights": {"data", "actions"},
		"rule2_group": {""}, "rule2_role": {""}}
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Set("issuer", idp.URL+"/realms/nope")
	if code, body := owner.post(c, bad); code != http.StatusBadRequest || !strings.Contains(body, "discovery couldn") || strings.Contains(body, "s3cret") {
		t.Fatalf("a bad issuer: %d %.3000s", code, body)
	}
	code, body := owner.post(c, form)
	if code != http.StatusOK || !strings.Contains(body, "The connection is saved") || strings.Contains(body, "s3cret") ||
		!strings.Contains(body, `value="mfa, otp"`) || !strings.Contains(body, `value="hq, office"`) {
		t.Fatalf("saved: %d %.4000s", code, body)
	}
	if code, body := owner.post(c+"/domain", url.Values{"domain": {"Acme.Example"}}); code != http.StatusOK ||
		!strings.Contains(body, "waiting for the owner") {
		t.Fatalf("a domain asked: %d %.3000s", code, body)
	}
	for _, try := range []func() (int, string){
		func() (int, string) { return person.get(c) },
		func() (int, string) { return person.post(c, form) },
	} {
		if code, _ := try(); code != http.StatusForbidden {
			t.Errorf("a person: %d", code)
		}
	}
	if code, _ := person.get("/admin/sso"); code != http.StatusNotFound {
		t.Errorf("a person's owner page: %d", code)
	}

	// The owner's page: their connection's rules name Acme; Acme's domain approved
	owner.get("/admin/sso")
	of := url.Values{"name": {"MSP"}, "issuer": {issuer}, "client_id": {"msp"}, "client_secret": {"x"}, "rule0_group": {"team"},
		"rule0_company": {acme}, "rule0_role": {"admin"}}
	if code, body := owner.post("/admin/sso", of); code != http.StatusOK || !strings.Contains(body, "The connection is saved") ||
		!strings.Contains(body, `<option value="`+acme+`" selected>Acme</option>`) || !strings.Contains(body, "acme.example") {
		t.Fatalf("the owner's: %d %.4000s", code, body)
	}
	if code, body := owner.post("/admin/sso/approve", url.Values{"domain": {"acme.example"}}); code != http.StatusOK ||
		!strings.Contains(body, "The domain is approved") {
		t.Fatalf("approved: %d %.3000s", code, body)
	}
	if _, body := owner.get("/c/" + acme); !strings.Contains(body, "sso.connection.set") || !strings.Contains(body, "sso.domain.approve") ||
		!strings.Contains(body, "sso.owner.mapping") {
		t.Fatalf("the company's audit log: %.6000s", body)
	}
	// Acme's page shows the owner's team's rules for Acme; the owner refuses the domain; a done not known says nothing
	if code, body := owner.get(c + "?done=%3Cb%3Ex"); code != http.StatusOK || !strings.Contains(body, "The server owner&#39;s team (MSP) in this company") ||
		strings.Contains(body, "sso.done.") {
		t.Fatalf("Acme's page: %d %.4000s", code, body)
	}
	if code, body := owner.post("/admin/sso/refuse", url.Values{"domain": {"acme.example"}}); code != http.StatusOK ||
		!strings.Contains(body, "The domain is refused") || strings.Contains(body, "<code>acme.example</code>") {
		t.Fatalf("refused: %d %.3000s", code, body)
	}
}

// A sign-in through SSO in the browser: the e-mail without a password goes to the provider (a page of the panel's
// own that goes there), the provider's answer comes back with the browser's state, a session is made (full: the
// provider proved its second factor), a page of the panel's own goes on into it; another browser's answer, or the
// same one twice, is refused; a provider proving no second factor is followed by the panel's own.
func TestSSOSignIn(t *testing.T) {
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

	link := regexp.MustCompile(`<a id="go" href="([^"]+)"`)
	start := func(b *browser, email string) string {
		t.Helper()
		b.get("/signin")
		code, body := b.post("/signin", url.Values{"email": {email}, "password": {""}})
		m := link.FindStringSubmatch(body)
		if code != http.StatusOK || m == nil || !strings.Contains(body, `src="/static/go.js"`) {
			t.Fatalf("the way to the provider: %d %.3000s", code, body)
		}
		return html.UnescapeString(m[1])
	}
	callback := func(b *browser, cb string) (int, string) {
		t.Helper()
		u, _ := url.Parse(cb)
		if u.Host != "wm.example.com" || u.Path != SSOCallbackPath {
			t.Fatalf("the callback: %s", cb)
		}
		return b.get(u.Path + "?" + u.RawQuery)
	}

	anna := e.browser()
	authURL := start(anna, "anna@acme.example")
	cb := p.Authorize(t, authURL, map[string]any{"sub": "s-anna", "email": "anna@acme.example", "groups": []string{"wm-admins"},
		"amr": []string{"pwd", "mfa"}})
	// Another browser bringing the answer: refused (its state isn't that browser's)
	if code, body := callback(e.browser(), cb); code != http.StatusBadRequest || !strings.Contains(body, "start again") {
		t.Fatalf("another browser: %d %.2000s", code, body)
	}
	code, body := callback(anna, cb)
	m := link.FindStringSubmatch(body)
	if code != http.StatusOK || m == nil || m[1] != "/" {
		t.Fatalf("signed in: %d %.3000s", code, body)
	}
	if code, body := anna.get("/c/" + acme); code != http.StatusOK || !strings.Contains(body, "Acme") {
		t.Fatalf("Acme's page: %d %.2000s", code, body)
	}
	if code, _ := callback(anna, cb); code != http.StatusBadRequest {
		t.Fatalf("the answer twice: %d", code)
	}
	if _, body := owner.get("/c/" + acme); !strings.Contains(body, "sso.signin") {
		t.Fatalf("the audit log: %.6000s", body)
	}

	// A session from SSO is as fresh as the provider's sign-in: 11 minutes on, no wmanager-sign code, a link to sign
	// in afresh at the provider (prompt=login), after which there is one
	e.clock.add(11 * time.Minute)
	anna.get("/account")
	code, body = anna.post("/account/sign-code", nil)
	fresh := regexp.MustCompile(`href="(/signin/sso/[0-9a-f-]{36}\?fresh=1)"`).FindStringSubmatch(body)
	if fresh == nil || signCodeRe.MatchString(body) {
		t.Fatalf("a stale SSO session's code: %d %.3000s", code, body)
	}
	_, body = anna.get(html.UnescapeString(fresh[1]))
	m = link.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("the fresh sign-in's way: %.2000s", body)
	}
	cb = p.Authorize(t, html.UnescapeString(m[1]), map[string]any{"sub": "s-anna", "email": "anna@acme.example", "groups": []string{"wm-admins"},
		"amr": []string{"pwd", "mfa"}})
	if p.LastAuth.Get("prompt") != "login" {
		t.Fatalf("not a fresh sign-in: %v", p.LastAuth)
	}
	if code, _ := callback(anna, cb); code != http.StatusOK {
		t.Fatalf("signed in afresh: %d", code)
	}
	anna.get("/account")
	if code, body := anna.post("/account/sign-code", nil); !signCodeRe.MatchString(body) {
		t.Fatalf("the code after a fresh sign-in: %d %.3000s", code, body)
	}

	// No second factor proven: the panel's own, set up at the first sign-in
	bob := e.browser()
	cb = p.Authorize(t, start(bob, "bob@acme.example"), map[string]any{"sub": "s-bob", "email": "bob@acme.example", "groups": []string{"wm-admins"},
		"amr": []string{"pwd"}})
	if code, body := callback(bob, cb); code != http.StatusOK || link.FindStringSubmatch(body)[1] != "/signin/totp" {
		t.Fatalf("no second factor proven: %d %.3000s", code, body)
	}
	if code, body := bob.get("/signin/totp"); code != http.StatusOK || !secretRe.MatchString(body) {
		t.Fatalf("the second factor's setup: %d %.2000s", code, body)
	}
	if _, body := bob.get("/c/" + acme); strings.Contains(body, "/c/"+acme+"/sso") {
		t.Fatal("into the panel before the second factor")
	}

	// An e-mail without SSO and without a password: the password asked for; the connection's own link
	if code, body := e.browser().post("/signin", url.Values{"email": {"x@other.example"}, "password": {""}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "Enter your password") {
		t.Fatalf("no SSO: %d %.2000s", code, body)
	}
}

// A passkey checked in a session from SSO (v1.3, requirement 20a): an API token, made through SSO, wants a passkey
// checked within 5 minutes, one the company vouched for; the person's code compared by an administrator (with a
// password and the panel's second factor, needing no check); 5 minutes on, checked again.
func TestSSOPasskeyCheck(t *testing.T) {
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
	owner.post("/c/"+acme+"/sso", url.Values{"name": {"IdP"}, "issuer": {p.Issuer}, "client_id": {"wmanager"}, "client_secret": {"s3cret"},
		"mfa_amr": {"mfa"}, "rule0_group": {"wm-admins"}, "rule0_role": {"admin"}})
	owner.post("/c/"+acme+"/sso/domain", url.Values{"domain": {"acme.example"}})
	owner.get("/admin/sso")
	owner.post("/admin/sso/approve", url.Values{"domain": {"acme.example"}})

	anna := e.browser()
	anna.get("/signin")
	_, body := anna.post("/signin", url.Values{"email": {"anna@acme.example"}, "password": {""}})
	link := regexp.MustCompile(`<a id="go" href="([^"]+)"`)
	cb, _ := url.Parse(p.Authorize(t, html.UnescapeString(link.FindStringSubmatch(body)[1]), map[string]any{"sub": "s-anna",
		"email": "anna@acme.example", "groups": []string{"wm-admins"}, "amr": []string{"mfa"}}))
	anna.get(cb.Path + "?" + cb.RawQuery)
	token := url.Values{"name": {"ci"}, "rights": {"data"}, "units": {"all"}, "expires": {e.clock.now().AddDate(0, 1, 0).Format(time.DateOnly)}}

	anna.get("/c/" + acme + "/tokens")
	if code, body := anna.post("/c/"+acme+"/tokens", token); code != http.StatusForbidden || !strings.Contains(body, "Check your passkey") ||
		!strings.Contains(body, "no passkey yet") {
		t.Fatalf("a token without a passkey: %d %.2000s", code, body)
	}
	// A passkey added (the session fresh: just signed in), its code on the account's page
	pk := authtest.NewPasskey("wm.example.com", "https://wm.example.com")
	anna.get("/account")
	_, opts := anna.postJSON("/account/passkey/begin", "", nil)
	answer, err := pk.Register(opts)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := anna.postJSON("/account/passkey/finish?name=Key", "", answer); code != http.StatusOK {
		t.Fatalf("the passkey: %d %s", code, out)
	}
	_, body = anna.get("/account")
	m := regexp.MustCompile(`code for vouching: <code>([0-9A-F]{4}-[0-9A-F]{4})</code>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no code for vouching: %.3000s", body)
	}
	check := func() {
		t.Helper()
		_, opts := anna.postJSON("/account/passkey/check/begin", "", nil)
		a, err := pk.Assert(opts)
		if err != nil {
			t.Fatal(err)
		}
		if code, out := anna.postJSON("/account/passkey/check/finish?next=/c/"+acme+"/tokens", "", a); code != http.StatusOK ||
			!strings.Contains(string(out), `"redirect":"/c/`+acme+`/tokens"`) {
			t.Fatalf("the check: %d %s", code, out)
		}
	}
	// Checked, but not vouched for: still refused
	anna.post("/c/"+acme+"/tokens", token)
	check()
	anna.get("/c/" + acme + "/tokens")
	if code, _ := anna.post("/c/"+acme+"/tokens", token); code != http.StatusForbidden {
		t.Fatalf("a passkey not vouched for: %d", code)
	}
	// The owner, an administrator of Acme with a password and the panel's second factor, vouches: the code compared
	if code, body := owner.get("/c/" + acme + "/passkeys"); code != http.StatusOK || !strings.Contains(body, "anna@acme.example") {
		t.Fatalf("the passkeys waiting: %d %.2000s", code, body)
	}
	id := regexp.MustCompile(`name="passkey" value="([^"]+)"`).FindStringSubmatch(owner.last)[1]
	if code, _ := owner.post("/c/"+acme+"/passkeys", url.Values{"passkey": {id}, "code": {"GGGG-GGGG"}}); code != http.StatusBadRequest {
		t.Fatalf("a wrong code: %d", code)
	}
	if code, body := owner.post("/c/"+acme+"/passkeys", url.Values{"passkey": {id}, "code": {strings.ToLower(m[1])}}); code != http.StatusOK ||
		!strings.Contains(body, "The passkey is vouched for") {
		t.Fatalf("vouched: %d %.2000s", code, body)
	}
	// Checked and vouched for: the token made; 5 minutes on, checked again
	anna.get("/c/" + acme + "/tokens")
	if code, body := anna.post("/c/"+acme+"/tokens", token); code != http.StatusOK || !strings.Contains(body, "copy it now") {
		t.Fatalf("the token: %d %.2000s", code, body)
	}
	e.clock.add(6 * time.Minute)
	anna.get("/c/" + acme + "/tokens")
	if code, _ := anna.post("/c/"+acme+"/tokens", url.Values{"name": {"ci2"}, "rights": {"data"}, "units": {"all"},
		"expires": {e.clock.now().AddDate(0, 1, 0).Format(time.DateOnly)}}); code != http.StatusForbidden {
		t.Fatalf("6 minutes on: %d", code)
	}
	if _, body := owner.get("/c/" + acme); !strings.Contains(body, "passkey.vouch") {
		t.Fatalf("the audit log: %.6000s", body)
	}
}

// The owner's team (v1.3, requirement 20a): a passkey vouched for in one company counts in no other; the owner's
// vouching counts in each company of the team.
func TestSSOOwnerTeamVouch(t *testing.T) {
	e := setup(t)
	p := ssotest.New(t, "msp", "s3cret")
	p.Now = e.clock.now
	e.panel.LokiClient, e.panel.PrivateTargets, e.panel.PublicURL = p.Client(), true, "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	owner.post("/admin/company", url.Values{"name": {"Beta"}})
	acme, beta := owner.idOf("Acme"), owner.idOf("Beta")
	owner.get("/admin/sso")
	owner.post("/admin/sso", url.Values{"name": {"MSP"}, "issuer": {p.Issuer}, "client_id": {"msp"}, "client_secret": {"s3cret"},
		"mfa_amr": {"mfa"}, "rule0_group": {"team"}, "rule0_company": {acme}, "rule0_role": {"admin"},
		"rule1_group": {"team"}, "rule1_company": {beta}, "rule1_role": {"admin"}})
	owner.post("/admin/sso/domain", url.Values{"domain": {"msp.example"}})
	owner.get("/admin/sso")
	owner.post("/admin/sso/approve", url.Values{"domain": {"msp.example"}})

	ola := e.browser()
	ola.get("/signin")
	_, body := ola.post("/signin", url.Values{"email": {"ola@msp.example"}, "password": {""}})
	m := regexp.MustCompile(`<a id="go" href="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("the sign-in: %.2000s", body)
	}
	cb, _ := url.Parse(p.Authorize(t, html.UnescapeString(m[1]), map[string]any{"sub": "s-ola", "email": "ola@msp.example",
		"groups": []string{"team"}, "amr": []string{"mfa"}}))
	ola.get(cb.Path + "?" + cb.RawQuery)
	pk := authtest.NewPasskey("wm.example.com", "https://wm.example.com")
	ola.get("/account")
	_, opts := ola.postJSON("/account/passkey/begin", "", nil)
	answer, err := pk.Register(opts)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := ola.postJSON("/account/passkey/finish?name=Key", "", answer); code != http.StatusOK {
		t.Fatalf("the passkey: %d %s", code, out)
	}
	_, body = ola.get("/account")
	code := regexp.MustCompile(`code for vouching: <code>([0-9A-F]{4}-[0-9A-F]{4})</code>`).FindStringSubmatch(body)[1]
	ola.get("/account")
	_, opts = ola.postJSON("/account/passkey/check/begin", "", nil)
	a, err := pk.Assert(opts)
	if err != nil {
		t.Fatal(err)
	}
	if status, out := ola.postJSON("/account/passkey/check/finish?next=//evil.example", "", a); status != http.StatusOK ||
		!strings.Contains(string(out), `"redirect":"/"`) {
		t.Fatalf("the check (another site's next): %d %s", status, out)
	}
	tokenIn := func(c string) int {
		t.Helper()
		ola.get("/c/" + c + "/tokens")
		status, _ := ola.post("/c/"+c+"/tokens", url.Values{"name": {"ci"}, "rights": {"data"}, "units": {"all"},
			"expires": {e.clock.now().AddDate(0, 1, 0).Format(time.DateOnly)}})
		return status
	}
	vouch := func(page string) {
		t.Helper()
		_, body := owner.get(page)
		id := regexp.MustCompile(`name="passkey" value="([^"]+)"`).FindStringSubmatch(body)
		if id == nil {
			t.Fatalf("nothing waiting on %s: %.2000s", page, body)
		}
		if status, body := owner.post(page, url.Values{"passkey": {id[1]}, "code": {code}}); status != http.StatusOK ||
			!strings.Contains(body, "The passkey is vouched for") {
			t.Fatalf("vouched on %s: %d %.2000s", page, status, body)
		}
	}
	// Vouched for in Acme (by the owner, no member of it): Acme yes, Beta no
	vouch("/c/" + acme + "/passkeys")
	if status := tokenIn(acme); status != http.StatusOK {
		t.Fatalf("Acme: %d", status)
	}
	if status := tokenIn(beta); status != http.StatusForbidden {
		t.Fatalf("Beta, vouched for in Acme only: %d", status)
	}
	// The owner's vouching, for the team: Beta too; then nothing waits there
	vouch("/admin/passkeys")
	if status := tokenIn(beta); status != http.StatusOK {
		t.Fatalf("Beta, the owner's vouching: %d", status)
	}
	if _, body := owner.get("/admin/passkeys"); !strings.Contains(body, "No passkeys waiting") {
		t.Fatalf("still waiting: %.2000s", body)
	}
	// Ola, an administrator of Acme, can't vouch for the owner's team
	if status, _ := ola.get("/admin/passkeys"); status != http.StatusNotFound {
		t.Fatalf("the owner's page for a team member: %d", status)
	}
}
