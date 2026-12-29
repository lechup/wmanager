package web

import (
	"context"
	"encoding/json/v2"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/auth/authtest"
	"github.com/lechup/wmanager/server/internal/compliance"
	"github.com/lechup/wmanager/server/internal/notices"
	"github.com/lechup/wmanager/server/internal/sso"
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

// A SAML connection in the panel (v1.3, requirement 20b): its metadata read from its address, or pasted (as large as
// 1 MB, past the forms' 64 KB), the panel's metadata of it public with its entity id and assertion consumer service,
// the metadata read again only when asked; a metadata address not found says so.
func TestSSOSAMLPages(t *testing.T) {
	e := setup(t)
	p := ssotest.NewSAML(t)
	e.panel.LokiClient, e.panel.PrivateTargets, e.panel.PublicURL = p.Client(), true, "https://wm.example.com"

	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	c := "/c/" + acme + "/sso"

	if code, body := owner.get(c); code != http.StatusOK || !strings.Contains(body, `name="kind" value="saml"`) ||
		!strings.Contains(body, `name="metadata_url"`) || strings.Contains(body, "/reread") {
		t.Fatalf("the page: %d %.3000s", code, body)
	}
	form := url.Values{"kind": {"saml"}, "name": {"Keycloak"}, "metadata_url": {p.Server.URL + "/nope"}, "email_attribute": {"email"},
		"groups_attribute": {"memberOf"}, "saml_context": {"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract"},
		"rule0_group": {"wm-admins"}, "rule0_role": {"admin"}}
	if code, body := owner.post(c, form); code != http.StatusBadRequest || !strings.Contains(body, "the address answered 404") {
		t.Fatalf("an address not found: %d %.3000s", code, body)
	}
	form.Set("metadata_url", p.MetadataURL)
	code, body := owner.post(c, form)
	m := regexp.MustCompile(`https://wm\.example\.com/signin/saml/([0-9a-f-]{36})/metadata`).FindStringSubmatch(body)
	if code != http.StatusOK || !strings.Contains(body, "The connection is saved") || m == nil || !strings.Contains(body, "https://wm.example.com/signin/saml/acs") ||
		!strings.Contains(body, `value="memberOf"`) || !strings.Contains(body, `value="email"`) || !strings.Contains(body, "/reread") ||
		!strings.Contains(body, html.EscapeString(p.EntityID)) || p.Reads() != 1 {
		t.Fatalf("saved: %d %.5000s", code, body)
	}

	// The OIDC fields, hidden, carry no entity id (not a URL at Authentik's: the browser would refuse the form)
	if m := regexp.MustCompile(`name="issuer"[^>]*value="([^"]*)"`).FindStringSubmatch(body); m == nil || m[1] != "" {
		t.Fatalf("the issuer's field: %q", m)
	}

	// The panel's metadata: public, its entity id its own address
	anon := e.browser()
	if code, body := anon.get("/signin/saml/" + m[1] + "/metadata"); code != http.StatusOK || !strings.Contains(body, `entityID="`+m[0]+`"`) ||
		!strings.Contains(body, `use="encryption"`) || !strings.Contains(body, `AuthnRequestsSigned="true"`) {
		t.Fatalf("the panel's metadata: %d %.3000s", code, body)
	}
	if code, _ := anon.get("/signin/saml/00000000-0000-0000-0000-000000000000/metadata"); code != http.StatusNotFound {
		t.Errorf("no connection: %d", code)
	}

	// Read again when asked
	p.Rotate(t)
	owner.get(c)
	if code, body := owner.post(c+"/reread", nil); code != http.StatusOK || !strings.Contains(body, "The metadata is read again") || p.Reads() != 2 {
		t.Fatalf("read again: %d %.3000s", code, body)
	}

	// Pasted, as large as 1 MB
	pasted := url.Values{}
	for k, v := range form {
		pasted[k] = v
	}
	pasted.Del("metadata_url")
	pasted.Set("metadata_xml", strings.Replace(string(p.Metadata(t)), "?>", "?><!--"+strings.Repeat("x", 300<<10)+"-->", 1))
	if code, body := owner.post(c, pasted); code != http.StatusOK || !strings.Contains(body, "The connection is saved") || strings.Contains(body, "/reread") {
		t.Fatalf("pasted: %d %.3000s", code, body)
	}
	pasted.Set("metadata_xml", "<html/>")
	if code, body := owner.post(c, pasted); code != http.StatusBadRequest || !strings.Contains(body, "the metadata isn&#39;t SAML&#39;s") {
		t.Fatalf("pasted, not SAML's: %d %.3000s", code, body)
	}
}

// A SAML sign-in in the browser (v1.3, requirement 20b): the e-mail goes to the provider (a page that goes there, the
// browser's sign-in under way in a cookie of its own, SameSite=None), the provider's answer posted back from its own
// site (the cross-origin protection passed by, no CSRF token), a session made: at the password step, the panel's own
// second factor next, when the provider proved none; full when it did. Without the browser's cookie, refused.
func TestSSOSAMLSignIn(t *testing.T) {
	e := setup(t)
	p := ssotest.NewSAML(t)
	e.panel.LokiClient, e.panel.PrivateTargets, e.panel.PublicURL = p.Client(), true, "https://wm.example.com"
	const twoFactor = "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract"

	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	c := "/c/" + acme + "/sso"
	owner.get(c)
	_, body := owner.post(c, url.Values{"kind": {"saml"}, "name": {"IdP"}, "metadata_url": {p.MetadataURL}, "groups_attribute": {"groups"},
		"saml_context": {twoFactor}, "rule0_group": {"wm-admins"}, "rule0_role": {"admin"}})
	m := regexp.MustCompile(`https://wm\.example\.com/signin/saml/([0-9a-f-]{36})/metadata`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("saved: %.3000s", body)
	}
	owner.post(c+"/domain", url.Values{"domain": {"acme.example"}})
	owner.get("/admin/sso")
	if code, body := owner.post("/admin/sso/approve", url.Values{"domain": {"acme.example"}}); code != http.StatusOK {
		t.Fatalf("approved: %d %.2000s", code, body)
	}
	_, md := e.browser().get("/signin/saml/" + m[1] + "/metadata")

	// The connection's own link: the cookie of the sign-in under way SameSite=None (the answer is a cross-site POST)
	resp, err := e.srv.Client().Get(e.srv.URL + "/signin/sso/" + m[1])
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if sc := strings.Join(resp.Header.Values("Set-Cookie"), "\n"); !strings.Contains(sc, SAMLCookie+"=") || !strings.Contains(sc, "SameSite=None") ||
		!strings.Contains(sc, "Secure") || !strings.Contains(sc, "HttpOnly") || strings.Contains(sc, SSOCookie+"=") {
		t.Fatalf("the cookie: %s", sc)
	}

	signIn := func(b *browser, acr string) (string, url.Values) {
		t.Helper()
		b.get("/signin")
		_, body := b.post("/signin", url.Values{"email": {"ann@acme.example"}, "password": {""}})
		m := regexp.MustCompile(`<a id="go" href="([^"]+)"`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("the sign-in: %.2000s", body)
		}
		acs, form := p.Answer(t, html.UnescapeString(m[1]), []byte(md), ssotest.SAMLAnswer{Now: e.clock.now(), Session: saml.Session{
			NameID: "ann@acme.example", NameIDFormat: string(saml.EmailAddressNameIDFormat), AuthnContextClassRef: acr,
			CustomAttributes: []saml.Attribute{{Name: "groups", Values: []saml.AttributeValue{{Value: "wm-admins"}}}}}})
		return strings.TrimPrefix(acs, "https://wm.example.com"), form
	}
	cross := []string{"Sec-Fetch-Site", "cross-site", "Origin", p.Server.URL}

	// A password only at the provider: the panel's own second factor next (its TOTP set up first)
	ann := e.browser()
	acs, form := signIn(ann, "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")
	if acs != sso.SAMLACSPath {
		t.Fatalf("the ACS: %s", acs)
	}
	if code, body := ann.post(acs, form, cross...); code != http.StatusOK || !strings.Contains(body, `href="/signin/totp"`) {
		t.Fatalf("signed in: %d %.3000s", code, body)
	}
	if code, body := ann.get("/signin/totp"); code != http.StatusOK || !secretRe.MatchString(body) {
		t.Fatalf("the TOTP's setup: %d %.2000s", code, body)
	}
	if _, body := ann.get("/c/" + acme); strings.Contains(body, "/c/"+acme+"/sso") {
		t.Fatal("a full session without the second factor")
	}

	// Its second factor proven: a full session
	bob := e.browser()
	acs, form = signIn(bob, twoFactor)
	if code, body := bob.post(acs, form, cross...); code != http.StatusOK || !strings.Contains(body, `href="/"`) {
		t.Fatalf("proven: %d %.3000s", code, body)
	}
	if code, body := bob.get("/c/" + acme); code != http.StatusOK || !strings.Contains(body, "Acme") {
		t.Fatalf("the company: %d %.2000s", code, body)
	}

	// Another browser's answer (without its cookie): refused
	eve, other := e.browser(), e.browser()
	acs, form = signIn(other, twoFactor)
	if code, body := eve.post(acs, form, cross...); code != http.StatusBadRequest || !strings.Contains(body, "isn&#39;t this browser&#39;s") {
		t.Fatalf("another browser's: %d %.2000s", code, body)
	}

	// The owner may let another of the provider's accounts take an account of SSO's (its account there made again)
	if _, body := owner.get("/admin"); !strings.Contains(body, "Let another account at IdP take it") {
		t.Fatalf("the owner's page: %.4000s", body)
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

	// A token without auth_time: signed in, but the time of the provider's sign-in isn't known, so the session is never
	// fresh (a token's iat is given from a provider's session left in the browser too): no wmanager-sign code, the link
	// to sign in afresh
	cara := e.browser()
	cb = p.Authorize(t, start(cara, "cara@acme.example"), map[string]any{"sub": "s-cara", "email": "cara@acme.example",
		"groups": []string{"wm-admins"}, "amr": []string{"mfa"}, "auth_time": nil})
	if code, body := callback(cara, cb); code != http.StatusOK || link.FindStringSubmatch(body)[1] != "/" {
		t.Fatalf("no auth_time: %d %.3000s", code, body)
	}
	cara.get("/account")
	if code, body := cara.post("/account/sign-code", nil); signCodeRe.MatchString(body) || !strings.Contains(body, "?fresh=1") {
		t.Fatalf("a session without auth_time's code: %d %.3000s", code, body)
	}

	// An e-mail without SSO and without a password: the password asked for; the connection's own link
	if code, body := e.browser().post("/signin", url.Values{"email": {"x@other.example"}, "password": {""}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "Enter your password") {
		t.Fatalf("no SSO: %d %.2000s", code, body)
	}
}

// ssoSignInAs signs a browser in through the provider, its second factor proven.
func ssoSignInAs(t *testing.T, b *browser, p *ssotest.Provider, email, sub string, groups ...string) {
	t.Helper()
	b.get("/signin")
	_, body := b.post("/signin", url.Values{"email": {email}, "password": {""}})
	m := regexp.MustCompile(`<a id="go" href="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("the sign-in of %s: %.2000s", email, body)
	}
	cb, _ := url.Parse(p.Authorize(t, html.UnescapeString(m[1]), map[string]any{"sub": sub, "email": email, "groups": groups,
		"amr": []string{"mfa"}}))
	b.get(cb.Path + "?" + cb.RawQuery)
}

// addPasskey adds a passkey on the account's page (the session fresh: just signed in).
func addPasskey(t *testing.T, b *browser) *authtest.Passkey {
	t.Helper()
	pk := authtest.NewPasskey("wm.example.com", "https://wm.example.com")
	b.get("/account")
	_, opts := b.postJSON("/account/passkey/begin", "", nil)
	answer, err := pk.Register(opts)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := b.postJSON("/account/passkey/finish?name=Key", "", answer); code != http.StatusOK {
		t.Fatalf("the passkey: %d %s", code, out)
	}
	return pk
}

// checkPasskey checks a passkey in the session, then goes to next.
func checkPasskey(t *testing.T, b *browser, pk *authtest.Passkey, next string) {
	t.Helper()
	b.get("/account")
	_, opts := b.postJSON("/account/passkey/check/begin", "", nil)
	a, err := pk.Assert(opts)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := b.postJSON("/account/passkey/check/finish?next="+url.QueryEscape(next), "", a); code != http.StatusOK ||
		!strings.Contains(string(out), `"redirect":"`+next+`"`) {
		t.Fatalf("the check: %d %s", code, out)
	}
}

var vouchCodeRe = regexp.MustCompile(`code for vouching: <code>([0-9A-F]{4}-[0-9A-F]{4})</code>`)

// vouchCodeOf is the code the account's page shows: the passkey's checked in the session.
func vouchCodeOf(t *testing.T, b *browser) string {
	t.Helper()
	_, body := b.get("/account")
	m := vouchCodeRe.FindAllStringSubmatch(body, -1)
	if len(m) != 1 {
		t.Fatalf("not one code for vouching: %.3000s", body)
	}
	return m[0][1]
}

// waitingID is the id of a passkey on a vouching page, in the row of an e-mail, in the form of an action.
func waitingID(t *testing.T, body, email, action string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<td>` + regexp.QuoteMeta(email) + `</td>.*?action="[^"]*` + regexp.QuoteMeta(action) +
		`" class="inline"><input type="hidden" name="csrf" value="[^"]*"><input type="hidden" name="passkey" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no passkey of %s for %s: %.3000s", email, action, body)
	}
	return m[1]
}

// A passkey checked in a session from SSO (v1.3, requirement 20a): an API token, made through SSO, wants a passkey
// checked within 5 minutes, one the company vouched for; the person's code compared by an administrator (with a
// password and the panel's second factor, needing no check; or one from SSO, their own passkey checked); 5 minutes
// on, checked again; a vouching withdrawn; a passkey vouched for removed only with one checked.
func TestSSOPasskeyCheck(t *testing.T) {
	e := setup(t)
	p := ssotest.New(t, "wmanager", "s3cret")
	p.Now = e.clock.now
	e.panel.LokiClient, e.panel.PrivateTargets, e.panel.PublicURL = p.Client(), true, "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	owner.post("/admin/company", url.Values{"name": {"Beta"}})
	acme, beta, me := owner.idOf("Acme"), owner.idOf("Beta"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	owner.get("/c/" + acme + "/sso")
	owner.post("/c/"+acme+"/sso", url.Values{"name": {"IdP"}, "issuer": {p.Issuer}, "client_id": {"wmanager"}, "client_secret": {"s3cret"},
		"mfa_amr": {"mfa"}, "rule0_group": {"wm-admins"}, "rule0_role": {"admin"}})
	owner.post("/c/"+acme+"/sso/domain", url.Values{"domain": {"acme.example"}})
	owner.get("/admin/sso")
	owner.post("/admin/sso/approve", url.Values{"domain": {"acme.example"}})

	anna := e.browser()
	ssoSignInAs(t, anna, p, "anna@acme.example", "s-anna", "wm-admins")
	token := func(name string) url.Values {
		return url.Values{"name": {name}, "rights": {"data"}, "units": {"all"}, "expires": {e.clock.now().AddDate(0, 1, 0).Format(time.DateOnly)}}
	}
	anna.get("/c/" + acme + "/tokens")
	if code, body := anna.post("/c/"+acme+"/tokens", token("ci")); code != http.StatusForbidden || !strings.Contains(body, "Check your passkey") ||
		!strings.Contains(body, "no passkey yet") {
		t.Fatalf("a token without a passkey: %d %.2000s", code, body)
	}
	pk := addPasskey(t, anna)
	if _, body := anna.get("/account"); vouchCodeRe.MatchString(body) || !strings.Contains(body, "Show my passkey&#39;s code") {
		t.Fatalf("a code shown before a check: %.3000s", body)
	}
	// Neither the ceremony of adding a passkey, nor a check's answered without the user's verification, checks one
	anna.get("/account")
	_, opts := anna.postJSON("/account/passkey/begin", "", nil)
	pk.NoUV = true
	a, err := pk.Assert(opts)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := anna.postJSON("/account/passkey/check/finish", "", a); code == http.StatusOK {
		t.Fatalf("the ceremony of adding a passkey: %d %s", code, out)
	}
	_, opts = anna.postJSON("/account/passkey/check/begin", "", nil)
	if a, err = pk.Assert(opts); err != nil {
		t.Fatal(err)
	}
	if code, out := anna.postJSON("/account/passkey/check/finish", "", a); code == http.StatusOK {
		t.Fatalf("a check without the user's verification: %d %s", code, out)
	}
	pk.NoUV = false
	// Checked, its code shown; not vouched for: still refused
	checkPasskey(t, anna, pk, "/account")
	code := vouchCodeOf(t, anna)
	anna.get("/c/" + acme + "/tokens")
	if status, _ := anna.post("/c/"+acme+"/tokens", token("ci")); status != http.StatusForbidden {
		t.Fatalf("a passkey not vouched for: %d", status)
	}
	// The owner, an administrator of Acme with a password and the panel's second factor, vouches: the code compared
	if status, body := owner.get("/c/" + acme + "/passkeys"); status != http.StatusOK || !strings.Contains(body, "anna@acme.example") {
		t.Fatalf("the passkeys waiting: %d %.2000s", status, body)
	}
	id := waitingID(t, owner.last, "anna@acme.example", "/passkeys")
	if status, _ := owner.post("/c/"+acme+"/passkeys", url.Values{"passkey": {id}, "code": {"GGGG-GGGG"}}); status != http.StatusBadRequest {
		t.Fatalf("a wrong code: %d", status)
	}
	if status, body := owner.post("/c/"+acme+"/passkeys", url.Values{"passkey": {id}, "code": {strings.ToLower(code)}}); status != http.StatusOK ||
		!strings.Contains(body, "The passkey is vouched for") {
		t.Fatalf("vouched: %d %.2000s", status, body)
	}
	// Checked and vouched for: the token made; Beta (not Anna's) answers nothing; 5 minutes on, checked again
	anna.get("/c/" + acme + "/tokens")
	if status, body := anna.post("/c/"+acme+"/tokens", token("ci")); status != http.StatusOK || !strings.Contains(body, "copy it now") {
		t.Fatalf("the token: %d %.2000s", status, body)
	}
	if status, _ := anna.get("/c/" + beta + "/passkeys"); status != http.StatusNotFound {
		t.Fatalf("another company's passkeys: %d", status)
	}
	e.clock.add(6 * time.Minute)
	anna.get("/c/" + acme + "/tokens")
	if status, _ := anna.post("/c/"+acme+"/tokens", token("ci2")); status != http.StatusForbidden {
		t.Fatalf("6 minutes on: %d", status)
	}
	// "End sessions" from the member list: the check goes back to the list (a member's own page is a person's rights)
	anna.get("/c/" + acme)
	if status, body := anna.post("/c/"+acme+"/member/"+me+"/end-sessions", nil); status != http.StatusForbidden ||
		!strings.Contains(body, `<a href="/c/`+acme+`">`) {
		t.Fatalf("End sessions unchecked: %d %.2000s", status, body)
	}

	// Bob, an administrator from SSO too: Anna vouches for his passkey only with her own checked
	bob := e.browser()
	ssoSignInAs(t, bob, p, "bob@acme.example", "s-bob", "wm-admins")
	pkb := addPasskey(t, bob)
	checkPasskey(t, bob, pkb, "/account")
	bobCode := vouchCodeOf(t, bob)
	_, body := anna.get("/c/" + acme + "/passkeys")
	bobID := waitingID(t, body, "bob@acme.example", "/passkeys")
	if status, body := anna.post("/c/"+acme+"/passkeys", url.Values{"passkey": {bobID}, "code": {bobCode}}); status != http.StatusForbidden ||
		!strings.Contains(body, "Check your passkey") {
		t.Fatalf("vouching without a check: %d %.2000s", status, body)
	}
	checkPasskey(t, anna, pk, "/c/"+acme+"/passkeys")
	anna.get("/c/" + acme + "/passkeys")
	if status, body := anna.post("/c/"+acme+"/passkeys", url.Values{"passkey": {bobID}, "code": {bobCode}}); status != http.StatusOK ||
		!strings.Contains(body, "The passkey is vouched for") {
		t.Fatalf("Anna vouching for Bob: %d %.2000s", status, body)
	}
	// Vouched for twice (another administrator at the same time): the same
	owner.get("/c/" + acme + "/passkeys")
	if status, _ := owner.post("/c/"+acme+"/passkeys", url.Values{"passkey": {bobID}, "code": {bobCode}}); status != http.StatusNotFound {
		t.Fatalf("vouched for again: %d", status)
	}

	// A key lost: the owner withdraws Anna's vouching; her passkey, checked, counts no more
	_, body = owner.get("/c/" + acme + "/passkeys")
	if status, body := owner.post("/c/"+acme+"/passkeys/withdraw", url.Values{"passkey": {waitingID(t, body, "anna@acme.example", "/withdraw")}}); status != http.StatusOK ||
		!strings.Contains(body, "The vouching is withdrawn") {
		t.Fatalf("withdrawn: %d %.2000s", status, body)
	}
	anna.get("/c/" + acme + "/tokens")
	if status, _ := anna.post("/c/"+acme+"/tokens", token("ci3")); status != http.StatusForbidden {
		t.Fatalf("a vouching withdrawn: %d", status)
	}

	// Bob's passkey, vouched for, is removed only with one vouched for checked within 5 minutes
	e.clock.add(6 * time.Minute)
	_, body = bob.get("/account")
	pkID := regexp.MustCompile(`name="id" value="([^"]+)"`).FindStringSubmatch(body)[1]
	if status, body := bob.post("/account/passkey/remove", url.Values{"id": {pkID}}); status != http.StatusForbidden ||
		!strings.Contains(body, "Check your passkey") {
		t.Fatalf("a passkey vouched for removed without a check: %d %.2000s", status, body)
	}
	checkPasskey(t, bob, pkb, "/account")
	bob.get("/account")
	if status, body := bob.post("/account/passkey/remove", url.Values{"id": {pkID}}); status != http.StatusOK || strings.Contains(body, `name="id"`) {
		t.Fatalf("removed: %d %.2000s", status, body)
	}
	if _, body := owner.get("/c/" + acme); !strings.Contains(body, "passkey.vouch") || !strings.Contains(body, "passkey.withdraw") {
		t.Fatalf("the audit log: %.6000s", body)
	}
}

// The alerts' e-mail addresses and the monthly compliance report (decided 2026-12-29): in a session from SSO, other
// addresses (some added or taken away) and the monthly report turned on want a passkey checked, as the alerts'
// webhooks do, and nothing is kept without one; the other settings, the same addresses in another case, and the
// report turned off need none; a session with a password and the panel's second factor needs none either.
func TestSSOAlertRecipients(t *testing.T) {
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
	owner.post("/c/"+acme+"/sso", url.Values{"name": {"IdP"}, "issuer": {p.Issuer}, "client_id": {"wmanager"}, "client_secret": {"s3cret"},
		"mfa_amr": {"mfa"}, "rule0_group": {"wm-admins"}, "rule0_role": {"admin"}})
	owner.post("/c/"+acme+"/sso/domain", url.Values{"domain": {"acme.example"}})
	owner.get("/admin/sso")
	owner.post("/admin/sso/approve", url.Values{"domain": {"acme.example"}})
	alertsForm := func(emails string) url.Values {
		return url.Values{"kinds": {"off"}, "off_days": {"3"}, "disk_pct": {"10"}, "disk_gb": {"15"}, "restart_days": {"7"},
			"defender_days": {"3"}, "emails": {emails}, "lang": {"en"}}
	}
	alertsKept := func() alerts.Settings {
		t.Helper()
		set, err := alerts.SettingsOf(ctx, e.panel.Store, me, acme)
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	complianceForm := func(monthly bool) url.Values {
		v := url.Values{"checks": {"firewall"}, "signature_days": {"3"}, "update_days": {"14"}, "contact_days": {"7"}}
		if monthly {
			v.Set("monthly", "on")
		}
		return v
	}
	monthly := func() bool {
		t.Helper()
		set, err := compliance.SettingsOf(ctx, e.panel.Store, me, acme)
		if err != nil {
			t.Fatal(err)
		}
		return set.Monthly
	}
	// The owner, with a password and the panel's second factor: an address kept without a check
	owner.get("/c/" + acme + "/alerts")
	if code, _ := owner.post("/c/"+acme+"/alerts/settings", alertsForm("it@acme.example")); code != http.StatusOK ||
		!strings.Contains(owner.last, "Saved") || !slices.Equal(alertsKept().Emails, []string{"it@acme.example"}) {
		t.Fatalf("the owner's address: %d %.2000s", code, owner.last)
	}

	anna := e.browser()
	ssoSignInAs(t, anna, p, "anna@acme.example", "s-anna", "wm-admins")
	// Another threshold, the same address in another case: kept without a check
	anna.get("/c/" + acme + "/alerts")
	form := alertsForm("IT@acme.example")
	form.Set("off_days", "5")
	if code, _ := anna.post("/c/"+acme+"/alerts/settings", form); code != http.StatusOK || !strings.Contains(anna.last, "Saved") ||
		alertsKept().OffDays != 5 {
		t.Fatalf("a threshold through SSO: %d %.2000s", code, anna.last)
	}
	// An address added, or the one there taken away: the page that checks a passkey, nothing kept
	for _, emails := range []string{"IT@acme.example\r\nmallory@evil.example", ""} {
		anna.get("/c/" + acme + "/alerts")
		form := alertsForm(emails)
		form.Set("off_days", "7")
		if code, body := anna.post("/c/"+acme+"/alerts/settings", form); code != http.StatusForbidden ||
			!strings.Contains(body, "Check your passkey") || !strings.Contains(body, `<a href="/c/`+acme+`/alerts">`) {
			t.Fatalf("the addresses %q unchecked: %d %.2000s", emails, code, body)
		}
		if set := alertsKept(); !slices.Equal(set.Emails, []string{"IT@acme.example"}) || set.OffDays != 5 {
			t.Fatalf("the addresses %q kept unchecked: %+v", emails, set)
		}
	}
	// The monthly report: the other settings kept without a check; turned on, the page that checks a passkey
	anna.get("/c/" + acme + "/compliance")
	if code, _ := anna.post("/c/"+acme+"/compliance/settings", complianceForm(false)); code != http.StatusOK ||
		!strings.Contains(anna.last, "Saved.") {
		t.Fatalf("the compliance settings through SSO: %d %.2000s", code, anna.last)
	}
	anna.get("/c/" + acme + "/compliance")
	if code, body := anna.post("/c/"+acme+"/compliance/settings", complianceForm(true)); code != http.StatusForbidden ||
		!strings.Contains(body, "Check your passkey") || !strings.Contains(body, `<a href="/c/`+acme+`/compliance">`) || monthly() {
		t.Fatalf("the monthly report unchecked: %d %.2000s", code, body)
	}
	// Her passkey checked, vouched for by the owner: both kept
	pk := addPasskey(t, anna)
	checkPasskey(t, anna, pk, "/account")
	vouch := vouchCodeOf(t, anna)
	owner.get("/c/" + acme + "/passkeys")
	if code, body := owner.post("/c/"+acme+"/passkeys", url.Values{"passkey": {waitingID(t, owner.last, "anna@acme.example", "/passkeys")},
		"code": {vouch}}); code != http.StatusOK || !strings.Contains(body, "The passkey is vouched for") {
		t.Fatalf("vouched: %d %.2000s", code, body)
	}
	anna.get("/c/" + acme + "/alerts")
	if code, _ := anna.post("/c/"+acme+"/alerts/settings", alertsForm("IT@acme.example\r\nsoc@acme.example")); code != http.StatusOK ||
		!slices.Equal(alertsKept().Emails, []string{"IT@acme.example", "soc@acme.example"}) {
		t.Fatalf("the addresses checked: %d %.2000s", code, anna.last)
	}
	anna.get("/c/" + acme + "/compliance")
	if code, _ := anna.post("/c/"+acme+"/compliance/settings", complianceForm(true)); code != http.StatusOK || !monthly() {
		t.Fatalf("the monthly report checked: %d %.2000s", code, anna.last)
	}
	// 6 minutes on: turned off without a check
	e.clock.add(6 * time.Minute)
	anna.get("/c/" + acme + "/compliance")
	if code, _ := anna.post("/c/"+acme+"/compliance/settings", complianceForm(false)); code != http.StatusOK || monthly() {
		t.Fatalf("the monthly report turned off: %d %.2000s", code, anna.last)
	}
}

// The alerts' e-mail addresses changed and the monthly compliance report turned on are e-mailed to all the company's
// administrators, as an alert webhook added is (decided 2026-12-29), in the alerts' language; the other settings,
// the same addresses in another order or case, and the report turned off, aren't.
func TestAlertRecipientNotices(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme := owner.idOf("Acme")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {owner.idOf("owner@example.com")}, "role": {"admin"}})
	e.person(owner, "pat@example.com", acme, "admin")
	e.person(owner, "paul@example.com", acme, "person")
	m := &pageMail{}
	ns := &notices.Sender{Store: e.panel.Store, Mail: m, Words: Words, PanelURL: "https://wm.example.com", Log: e.panel.Log}
	mails := func() string {
		t.Helper()
		if err := ns.Send(context.Background(), e.clock.now()); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		out := strings.Join(m.sent, "\n")
		m.sent = nil
		return out
	}
	mails() // the memberships'
	alertsForm := func(emails, offDays, lang string) url.Values {
		return url.Values{"kinds": {"off"}, "off_days": {offDays}, "disk_pct": {"10"}, "disk_gb": {"15"}, "restart_days": {"7"},
			"defender_days": {"3"}, "emails": {emails}, "lang": {lang}}
	}
	saveAlerts := func(form url.Values) {
		t.Helper()
		owner.get("/c/" + acme + "/alerts")
		if code, body := owner.post("/c/"+acme+"/alerts/settings", form); code != http.StatusOK || !strings.Contains(body, "Saved") {
			t.Fatalf("the alerts' settings %v: %d %.2000s", form, code, body)
		}
	}
	saveCompliance := func(monthly bool, signatureDays string) {
		t.Helper()
		v := url.Values{"checks": {"firewall"}, "signature_days": {signatureDays}, "update_days": {"14"}, "contact_days": {"7"}}
		if monthly {
			v.Set("monthly", "on")
		}
		owner.get("/c/" + acme + "/compliance")
		if code, body := owner.post("/c/"+acme+"/compliance/settings", v); code != http.StatusOK || !strings.Contains(body, "Saved.") {
			t.Fatalf("the compliance settings %v: %d %.2000s", v, code, body)
		}
	}
	const changed = "owner@example.com,pat@example.com|wmanager · Acme: the alerts' e-mail addresses changed by owner@example.com|"
	const turnedOn = "owner@example.com,pat@example.com|wmanager · Acme: the monthly compliance report turned on by owner@example.com|"

	// Addresses where there were none: e-mailed once, to the administrators (not Paul), with the entry's action
	saveAlerts(alertsForm("it@acme.example", "3", "en"))
	if got := mails(); strings.Count(got, changed) != 1 || !strings.Contains(got, "The company's audit log has them (alerts.set).") ||
		strings.Contains(got, "paul@example.com") {
		t.Fatalf("the addresses set: %s", got)
	}
	// Another threshold, the same address in another case: none
	saveAlerts(alertsForm("IT@acme.example", "5", "en"))
	if got := mails(); got != "" {
		t.Fatalf("a threshold: %s", got)
	}
	// One added, the two in another order, one taken away
	for _, c := range []struct {
		emails string
		sent   bool
	}{{"IT@acme.example\r\nsoc@acme.example", true}, {"soc@acme.example\r\nit@acme.example", false}, {"soc@acme.example", true}, {"", true}} {
		saveAlerts(alertsForm(c.emails, "5", "en"))
		if got := mails(); (strings.Count(got, changed) == 1) != c.sent {
			t.Fatalf("the addresses %q (e-mailed: %v): %s", c.emails, c.sent, got)
		}
	}
	// The monthly report: its other settings none; turned on, e-mailed; other settings while on, and off, none
	for _, c := range []struct {
		monthly bool
		days    string
		sent    bool
	}{{false, "3", false}, {true, "3", true}, {true, "4", false}, {false, "4", false}, {true, "4", true}} {
		saveCompliance(c.monthly, c.days)
		if got := mails(); (strings.Count(got, turnedOn) == 1) != c.sent ||
			(c.sent && !strings.Contains(got, "The company's audit log has its settings (compliance.set).")) {
			t.Fatalf("the report %v, %s days (e-mailed: %v): %s", c.monthly, c.days, c.sent, got)
		}
	}
	// In the alerts' language
	saveAlerts(alertsForm("", "5", "pl"))
	saveCompliance(false, "4")
	saveCompliance(true, "4")
	if got := mails(); !strings.Contains(got, "|wmanager · Acme: włączenie miesięcznego raportu zgodności, owner@example.com|") {
		t.Fatalf("in Polish: %s", got)
	}
}

// The owner's team (v1.3, requirement 20a): the owner vouches for its passkeys, not a company's administrators, and
// the owner's vouching counts in each company of the team.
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
	ssoSignInAs(t, ola, p, "ola@msp.example", "s-ola", "team")
	pk := addPasskey(t, ola)
	// A check's next of another site goes to the panel's own page
	ola.get("/account")
	_, opts := ola.postJSON("/account/passkey/check/begin", "", nil)
	a, err := pk.Assert(opts)
	if err != nil {
		t.Fatal(err)
	}
	if status, out := ola.postJSON("/account/passkey/check/finish?next=//evil.example", "", a); status != http.StatusOK ||
		!strings.Contains(string(out), `"redirect":"/"`) {
		t.Fatalf("the check (another site's next): %d %s", status, out)
	}
	code := vouchCodeOf(t, ola)
	tokenIn := func(c string) int {
		t.Helper()
		ola.get("/c/" + c + "/tokens")
		status, _ := ola.post("/c/"+c+"/tokens", url.Values{"name": {"ci"}, "rights": {"data"}, "units": {"all"},
			"expires": {e.clock.now().AddDate(0, 1, 0).Format(time.DateOnly)}})
		return status
	}
	// A company's page doesn't offer the team's passkeys, the owner's own as it is
	if _, body := owner.get("/c/" + acme + "/passkeys"); strings.Contains(body, "ola@msp.example") || !strings.Contains(body, "No passkeys waiting") {
		t.Fatalf("the team's passkey on a company's page: %.2000s", body)
	}
	if status := tokenIn(acme); status != http.StatusForbidden {
		t.Fatalf("Acme, not vouched for: %d", status)
	}
	// The owner's vouching, for the team: Acme and Beta; then nothing waits there
	_, body := owner.get("/admin/passkeys")
	if status, body := owner.post("/admin/passkeys", url.Values{"passkey": {waitingID(t, body, "ola@msp.example", "/passkeys")}, "code": {code}}); status != http.StatusOK ||
		!strings.Contains(body, "The passkey is vouched for") {
		t.Fatalf("vouched: %d %.2000s", status, body)
	}
	for _, c := range []string{acme, beta} {
		if status := tokenIn(c); status != http.StatusOK {
			t.Fatalf("%s, the owner's vouching: %d", c, status)
		}
	}
	if _, body := owner.get("/admin/passkeys"); !strings.Contains(body, "No passkeys waiting") || !strings.Contains(body, "ola@msp.example") {
		t.Fatalf("the owner's page: %.2000s", body)
	}
	// Ola, an administrator of Acme, can't open the owner's page
	if status, _ := ola.get("/admin/passkeys"); status != http.StatusNotFound {
		t.Fatalf("the owner's page for a team member: %d", status)
	}
}

// SSO required (v1.3, requirement 20a): only with a connection that signs the company in, not when it would lock the
// session setting it out; then a member with a password is refused (the panel and wmanager-sign), one from SSO and
// the owner aren't, an account for a provider that is down opens it only with a passkey, each such sign-in e-mailed
// to the administrators; the company's connection stays while it is required; lifted.
func TestSSORequired(t *testing.T) {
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
	pat := e.person(owner, "pat@example.com", acme, "admin")
	paul := e.person(owner, "paul@example.com", acme, "person")
	m := &pageMail{}
	ns := &notices.Sender{Store: e.panel.Store, Mail: m, Words: Words, PanelURL: "https://wm.example.com", Log: e.panel.Log}
	mails := func() string {
		t.Helper()
		if err := ns.Send(context.Background(), e.clock.now()); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		out := strings.Join(m.sent, "\n")
		m.sent = nil
		return out
	}

	owner.get("/c/" + acme + "/sso")
	if code, body := owner.post("/c/"+acme+"/sso/required", url.Values{"required": {"on"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "No connection signs this company in") {
		t.Fatalf("no connection: %d %.2000s", code, body)
	}
	owner.post("/c/"+acme+"/sso", url.Values{"name": {"IdP"}, "issuer": {p.Issuer}, "client_id": {"wmanager"}, "client_secret": {"s3cret"},
		"mfa_amr": {"mfa"}, "rule0_group": {"wm-admins"}, "rule0_role": {"admin"}})
	owner.post("/c/"+acme+"/sso/domain", url.Values{"domain": {"acme.example"}})
	owner.get("/admin/sso")
	owner.post("/admin/sso/approve", url.Values{"domain": {"acme.example"}})

	_, body := pat.get("/c/" + acme + "/sso")
	idOf := func(email string) string {
		t.Helper()
		m := regexp.MustCompile(`name="breakglass" value="([0-9a-f-]{36})"> ` + regexp.QuoteMeta(email)).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no candidate %s: %.3000s", email, body)
		}
		return m[1]
	}
	patID, paulID, ownerID := idOf("pat@example.com"), idOf("paul@example.com"), idOf("owner@example.com")
	// Pat (a password and a TOTP code) would lock themself out, named or not; three accounts are too many
	for _, bg := range [][]string{nil, {patID}} {
		pat.get("/c/" + acme + "/sso")
		if code, body := pat.post("/c/"+acme+"/sso/required", url.Values{"required": {"on"}, "breakglass": bg}); code != http.StatusBadRequest ||
			!strings.Contains(body, "would lock you out") {
			t.Fatalf("a lockout (%v): %d %.2000s", bg, code, body)
		}
	}
	if code, body := pat.post("/c/"+acme+"/sso/required", url.Values{"required": {"on"}, "breakglass": {patID, paulID, ownerID}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "at most two") {
		t.Fatalf("three: %d %.2000s", code, body)
	}
	// The owner requires it, Pat and Paul for a provider that is down: the administrators e-mailed
	owner.get("/c/" + acme + "/sso")
	if code, body := owner.post("/c/"+acme+"/sso/required", url.Values{"required": {"on"}, "breakglass": {patID, paulID}}); code != http.StatusOK ||
		!strings.Contains(body, "SSO required is saved") {
		t.Fatalf("required: %d %.2000s", code, body)
	}
	if got := mails(); !strings.Contains(got, "owner@example.com,pat@example.com|wmanager · Acme: SSO is required now|") ||
		!strings.Contains(got, "Accounts for a provider that is down: pat@example.com, paul@example.com.") {
		t.Fatalf("the e-mail: %s", got)
	}
	// Pat and Paul (a TOTP code) are refused, told how; the owner and Anna (from SSO) aren't
	for _, b := range []*browser{pat, paul} {
		if code, body := b.get("/c/" + acme + "/inventory"); code != http.StatusForbidden || !strings.Contains(body, "This company requires SSO") ||
			!strings.Contains(body, "Sign in through IdP") || !strings.Contains(body, "sign in with your password and a passkey") {
			t.Fatalf("a password's session: %d %.2000s", code, body)
		}
	}
	if code, _ := owner.get("/c/" + acme); code != http.StatusOK {
		t.Fatalf("the owner: %d", code)
	}
	anna := e.browser()
	ssoSignInAs(t, anna, p, "anna@acme.example", "s-anna", "wm-admins")
	if code, body := anna.get("/c/" + acme); code != http.StatusOK || !strings.Contains(body, "<td>SSO</td>") ||
		!strings.Contains(body, "password and passkey (provider down)") || !strings.Contains(body, "<td>password</td>") {
		t.Fatalf("Anna: %d %.4000s", code, body)
	}
	// wmanager-sign: Pat's token (from a TOTP session) opens Acme no more, its list saying why; Anna's does
	patTok, _ := pat.signIn()
	if code, out := e.api("GET", "companies/"+acme+"/chain", patTok, nil); code != http.StatusForbidden || !strings.Contains(string(out), "requires SSO") {
		t.Fatalf("Pat's token: %d %s", code, out)
	}
	if _, out := e.api("GET", "me", patTok, nil); !strings.Contains(string(out), `{"id":"`+acme+`","name":"Acme","role":"admin","sso_required":true}`) {
		t.Fatalf("Pat's companies: %s", out)
	}
	annaTok, _ := anna.signIn()
	if code, out := e.api("GET", "companies/"+acme+"/chain", annaTok, nil); code == http.StatusForbidden {
		t.Fatalf("Anna's token: %d %s", code, out)
	}
	// Pat adds a passkey (the administrators e-mailed: one with Pat's password and code could), signs in with it: Acme
	// opens, its first opening in the session and with a token of wmanager-sign each noted once
	pk := addPasskey(t, pat)
	if got := mails(); !strings.Contains(got, "|wmanager · Acme: pat@example.com added a passkey|") {
		t.Fatalf("the passkey's e-mail: %s", got)
	}
	pat.post("/signout", nil)
	e.clock.add(time.Minute)
	pat.get("/signin")
	pat.post("/signin", url.Values{"email": {"pat@example.com"}, "password": {pw}})
	_, opts := pat.postJSON("/signin/passkey/begin", "", nil)
	a, err := pk.Assert(opts)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := pat.postJSON("/signin/passkey/finish", "", a); code != http.StatusOK {
		t.Fatalf("Pat's passkey: %d %s", code, out)
	}
	if got := mails(); got != "" {
		t.Fatalf("e-mailed before Acme opened: %s", got)
	}
	for range 2 {
		if code, _ := pat.get("/c/" + acme); code != http.StatusOK {
			t.Fatalf("Pat with a passkey: %d", code)
		}
	}
	if got := mails(); strings.Count(got, "|wmanager · Acme: pat@example.com signed in for a provider that is down|") != 1 ||
		!strings.Contains(got, "opened it with a password and a passkey") {
		t.Fatalf("the opening's e-mail: %s", got)
	}
	patTok, _ = pat.signIn()
	for range 2 {
		if code, out := e.api("GET", "companies/"+acme+"/chain", patTok, nil); code == http.StatusForbidden {
			t.Fatalf("Pat's token from a passkey: %d %s", code, out)
		}
	}
	if got := mails(); strings.Count(got, "signed in for a provider that is down") != 1 {
		t.Fatalf("the token's e-mail: %s", got)
	}
	if _, body := owner.get("/c/" + acme); !strings.Contains(body, "sso.breakglass.open") || !strings.Contains(body, "sso.breakglass.passkey") ||
		!strings.Contains(body, "sso.required") {
		t.Fatalf("the audit log: %.6000s", body)
	}
	// The company's connection, and its last domain, stay while it is required
	owner.get("/c/" + acme + "/sso")
	if code, body := owner.post("/c/"+acme+"/sso/remove", nil); code != http.StatusBadRequest || !strings.Contains(body, "lift SSO required first") {
		t.Fatalf("the connection removed: %d %.2000s", code, body)
	}
	if code, body := owner.post("/c/"+acme+"/sso/domain/remove", url.Values{"domain": {"acme.example"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "lift SSO required first") {
		t.Fatalf("the domain removed: %d %.2000s", code, body)
	}
	// The owner refuses the domain (theirs to do): Acme is told no connection signs it in
	owner.get("/admin/sso")
	if code, _ := owner.post("/admin/sso/refuse", url.Values{"domain": {"acme.example"}}); code != http.StatusOK {
		t.Fatalf("refused: %d", code)
	}
	if got := mails(); !strings.Contains(got, "|wmanager · Acme: no connection signs the company in|") {
		t.Fatalf("uncovered: %s", got)
	}
	if _, body := owner.get("/c/" + acme); !strings.Contains(body, "sso.uncovered") {
		t.Fatalf("the audit log: %.6000s", body)
	}
	// Lifted: Paul opens it again; e-mailed
	owner.get("/c/" + acme + "/sso")
	if code, _ := owner.post("/c/"+acme+"/sso/required", nil); code != http.StatusOK {
		t.Fatalf("lifted: %d", code)
	}
	if got := mails(); !strings.Contains(got, "wmanager · Acme: SSO is no longer required|Acme no longer requires SSO") || strings.Contains(got, "EXTRA") {
		t.Fatalf("the e-mail: %s", got)
	}
	if code, _ := paul.get("/c/" + acme); code != http.StatusOK {
		t.Fatalf("Paul, lifted: %d", code)
	}
}

// End sessions (v1.3, requirement 20a): an administrator ends a member's sessions and wmanager-sign tokens (not a
// person, not of another company's account), the account its own, the owner anyone's; each change of the list is
// e-mailed to the company's administrators.
func TestEndSessions(t *testing.T) {
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	owner.post("/admin/company", url.Values{"name": {"Beta"}})
	acme, beta := owner.idOf("Acme"), owner.idOf("Beta")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {owner.idOf("owner@example.com")}, "role": {"admin"}})
	m := &pageMail{}
	ns := &notices.Sender{Store: e.panel.Store, Mail: m, Words: Words, PanelURL: "https://wm.example.com", Log: e.panel.Log}
	mails := func() string {
		t.Helper()
		if err := ns.Send(context.Background(), e.clock.now()); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		out := strings.Join(m.sent, "\n")
		m.sent = nil
		return out
	}
	pat := e.person(owner, "pat@example.com", acme, "admin")
	paul := e.person(owner, "paul@example.com", acme, "person")
	quinn := e.person(owner, "quinn@example.com", acme, "person")
	zed := e.person(owner, "zed@example.com", beta, "admin")
	owner.get("/admin")
	patID, paulID, zedID := owner.idOf("pat@example.com"), owner.idOf("paul@example.com"), owner.idOf("zed@example.com")
	if got := mails(); !strings.Contains(got, "pat@example.com|wmanager · Acme: member.set by owner@example.com|") {
		t.Fatalf("a membership's e-mail: %s", got)
	}
	paulTok, _ := paul.signIn()

	// A person can't; nor an administrator for another company's account
	quinn.get("/c/" + acme)
	if code, _ := quinn.post("/c/"+acme+"/member/"+paulID+"/end-sessions", nil); code != http.StatusForbidden {
		t.Fatalf("a person: %d", code)
	}
	pat.get("/c/" + acme)
	if code, _ := pat.post("/c/"+acme+"/member/"+zedID+"/end-sessions", nil); code != http.StatusNotFound {
		t.Fatalf("another company's account: %d", code)
	}
	// Pat ends Paul's: his session and wmanager-sign token go; Acme's administrators e-mailed
	pat.get("/c/" + acme)
	if code, body := pat.post("/c/"+acme+"/member/"+paulID+"/end-sessions", nil); code != http.StatusOK ||
		!strings.Contains(body, "sessions and wmanager-sign tokens are ended") {
		t.Fatalf("Paul's ended: %d %.2000s", code, body)
	}
	if _, body := paul.get("/account"); !strings.Contains(body, `name="password"`) {
		t.Fatalf("Paul still signed in: %.1000s", body)
	}
	if code, _ := e.api("GET", "me", paulTok, nil); code != http.StatusUnauthorized {
		t.Fatalf("Paul's token: %d", code)
	}
	if got := mails(); strings.Count(got, "|wmanager · Acme: account.sessions.end by pat@example.com|") != 1 {
		t.Fatalf("the e-mail, once: %s", got)
	}
	// The owner, an administrator of Acme too, ends from Acme no sessions of an account not in it (the entry would be
	// in Acme's audit log)
	owner.get("/c/" + acme)
	if code, _ := owner.post("/c/"+acme+"/member/"+zedID+"/end-sessions", nil); code != http.StatusNotFound {
		t.Fatalf("the owner, another company's account from Acme: %d", code)
	}
	if code, _ := zed.get("/c/" + beta); code != http.StatusOK {
		t.Fatalf("Zed signed out: %d", code)
	}
	if got := mails(); got != "" {
		t.Fatalf("an e-mail of nothing ended: %s", got)
	}
	// Quinn ends their own (this one too)
	quinn.get("/account")
	quinn.post("/account/sessions/end", nil)
	if _, body := quinn.get("/account"); !strings.Contains(body, `name="password"`) {
		t.Fatalf("Quinn still signed in: %.1000s", body)
	}
	// The owner ends Pat's; in the server's audit log
	owner.get("/admin")
	if code, body := owner.post("/admin/sessions/end", url.Values{"account": {patID}}); code != http.StatusOK ||
		!strings.Contains(body, "sessions and wmanager-sign tokens are ended") || !strings.Contains(body, "account.sessions.end") {
		t.Fatalf("Pat's ended by the owner: %d %.3000s", code, body)
	}
	if _, body := pat.get("/account"); !strings.Contains(body, `name="password"`) {
		t.Fatalf("Pat still signed in: %.1000s", body)
	}
}

// An account of the panel's own links itself to SSO from its page (the connection of its e-mail's domain): through
// the provider, then only through it, its password no more; the owner allows another's link at its next sign-in.
func TestSSOLink(t *testing.T) {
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
	dora := e.person(owner, "dora@acme.example", acme, "person")
	e.person(owner, "ivy@acme.example", acme, "person")
	stan := e.person(owner, "stan@acme.example", acme, "person")
	if _, body := dora.get("/account"); strings.Contains(body, "/account/sso/link") {
		t.Fatalf("a link with no connection: %.2000s", body)
	}
	owner.get("/c/" + acme + "/sso")
	owner.post("/c/"+acme+"/sso", url.Values{"name": {"IdP"}, "issuer": {p.Issuer}, "client_id": {"wmanager"}, "client_secret": {"s3cret"},
		"mfa_amr": {"mfa"}, "rule0_group": {"wm-admins"}, "rule0_role": {"admin"}})
	owner.post("/c/"+acme+"/sso/domain", url.Values{"domain": {"acme.example"}})
	owner.get("/admin/sso")
	owner.post("/admin/sso/approve", url.Values{"domain": {"acme.example"}})

	goRe := regexp.MustCompile(`<a id="go" href="([^"]+)"`)
	linkAs := func(b *browser, claims map[string]any) {
		t.Helper()
		b.get("/account")
		_, body := b.post("/account/sso/link", nil)
		m := goRe.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("the link's way to the provider: %.2000s", body)
		}
		cb, _ := url.Parse(p.Authorize(t, html.UnescapeString(m[1]), claims))
		b.get(cb.Path + "?" + cb.RawQuery)
	}
	// Dora links hers: to the provider, back signed in through it; another e-mail at the provider links nothing (her
	// session as it was)
	if _, body := dora.get("/account"); !strings.Contains(body, "Link to IdP") {
		t.Fatalf("no link on her page: %.3000s", body)
	}
	linkAs(dora, map[string]any{"sub": "s-dorota", "email": "dorota@acme.example", "groups": []string{}, "amr": []string{"mfa"}})
	if !strings.Contains(dora.last, "isn&#39;t this account&#39;s") {
		t.Fatalf("another e-mail: %.2000s", dora.last)
	}
	if code, body := dora.get("/account"); code != http.StatusOK || !strings.Contains(body, "Link to IdP") {
		t.Fatalf("her session after another e-mail: %d %.2000s", code, body)
	}
	linkAs(dora, map[string]any{"sub": "s-dora", "email": "dora@acme.example", "groups": []string{}, "amr": []string{"mfa"}})
	if code, body := dora.get("/account"); code != http.StatusOK || strings.Contains(body, "/account/sso/link") {
		t.Fatalf("Dora after the link: %d %.3000s", code, body)
	}
	if code, body := dora.get("/c/" + acme); code != http.StatusOK {
		t.Fatalf("her company: %d %.2000s", code, body)
	}
	// Linked: no link again (its session from SSO)
	dora.get("/account")
	if code, body := dora.post("/account/sso/link", nil); code != http.StatusForbidden || !strings.Contains(body, "isn&#39;t linked to SSO") {
		t.Fatalf("a link again: %d %.2000s", code, body)
	}
	// Her password no more
	again := e.browser()
	again.get("/signin")
	if code, body := again.post("/signin", url.Values{"email": {"dora@acme.example"}, "password": {pw}}); code < 400 {
		t.Fatalf("her password after the link: %d %.2000s", code, body)
	}
	if _, body := owner.get("/admin"); !regexp.MustCompile(`dora@acme.example</td><td>[^<]*</td>\s*<td>SSO`).MatchString(body) {
		t.Fatalf("an account of SSO on the owner's page: %.4000s", body)
	}

	// The owner allows Ivy's; her next sign-in through the provider links hers
	ivy := e.browser()
	ssoSignInAs(t, ivy, p, "ivy@acme.example", "s-ivy")
	if !strings.Contains(ivy.last, "An account of this e-mail exists already") {
		t.Fatalf("Ivy without the owner's consent: %.2000s", ivy.last)
	}
	_, body := owner.get("/admin")
	if !strings.Contains(body, "Allow linking to IdP") {
		t.Fatalf("no consent on the owner's page: %.4000s", body)
	}
	if code, body := owner.post("/admin/sso/link-allow", url.Values{"account": {owner.idOf("ivy@acme.example")}}); code != http.StatusOK ||
		!strings.Contains(body, "linking to SSO allowed until") {
		t.Fatalf("the consent: %d %.4000s", code, body)
	}
	if code, _ := owner.post("/admin/sso/link-allow", url.Values{"account": {me}}); code != http.StatusBadRequest {
		t.Fatalf("a consent for the owner: %d", code)
	}
	// Withdrawn by mistake's way, given again; neither by a member, nor without the form's token
	owner.get("/admin")
	if code, body := owner.post("/admin/sso/link-withdraw", url.Values{"account": {owner.idOf("ivy@acme.example")}}); code != http.StatusOK ||
		strings.Contains(body, "linking to SSO allowed until") {
		t.Fatalf("the consent withdrawn: %d %.4000s", code, body)
	}
	stan.get("/account")
	if code, _ := stan.post("/admin/sso/link-allow", url.Values{"account": {owner.idOf("ivy@acme.example")}}); code != http.StatusNotFound {
		t.Fatalf("a consent by a member: %d", code)
	}
	owner.get("/admin")
	if code, _ := owner.post("/admin/sso/link-allow", url.Values{"account": {owner.idOf("ivy@acme.example")}, "csrf": {"x"}}); code != http.StatusForbidden {
		t.Fatalf("a consent without the form's token: %d", code)
	}
	owner.get("/admin")
	owner.post("/admin/sso/link-allow", url.Values{"account": {owner.idOf("ivy@acme.example")}})
	ssoSignInAs(t, ivy, p, "ivy@acme.example", "s-ivy")
	if code, body := ivy.get("/account"); code != http.StatusOK || strings.Contains(body, "/account/sso/link") {
		t.Fatalf("Ivy linked: %d %.3000s", code, body)
	}
	if _, body := owner.get("/admin"); !regexp.MustCompile(`ivy@acme.example</td><td>[^<]*</td>\s*<td>SSO`).MatchString(body) {
		t.Fatalf("Ivy of SSO on the owner's page: %.4000s", body)
	}

	// A session whose second factor is older than 10 minutes links nothing, nor a form without its token
	stan.get("/account")
	if code, _ := stan.post("/account/sso/link", url.Values{"csrf": {"x"}}); code != http.StatusForbidden {
		t.Fatalf("a link without the form's token: %d", code)
	}
	e.clock.add(11 * time.Minute)
	stan.get("/account")
	if code, body := stan.post("/account/sso/link", nil); code != http.StatusForbidden || !strings.Contains(body, "sign in again before linking") {
		t.Fatalf("a link from a session not fresh: %d %.2000s", code, body)
	}

	// The owner's consent at once (20c): Stan's, the domain's and Acme's one account left to link
	if _, body := owner.get("/admin/sso"); strings.Count(body, "Allow linking (accounts: 1)") != 2 {
		t.Fatalf("no consent at once: %.6000s", body)
	}
	if code, body := owner.post("/admin/sso/link-allow-all", url.Values{"domain": {"acme.example"}}); code != http.StatusOK ||
		!strings.Contains(body, "Consent to link given for 7 days (accounts: 1).") || strings.Count(body, "Withdraw the consents (1)") != 2 {
		t.Fatalf("given at once: %d %.6000s", code, body)
	}
	if _, body := owner.get("/admin"); !strings.Contains(body, "linking to SSO allowed until") {
		t.Fatalf("Stan's consent on the owner's page: %.4000s", body)
	}
	// Neither by a member, nor for a domain and a company both, nor without the form's token
	stan.get("/account")
	if code, _ := stan.post("/admin/sso/link-allow-all", url.Values{"company": {acme}}); code != http.StatusNotFound {
		t.Fatalf("a consent at once by a member: %d", code)
	}
	owner.get("/admin/sso")
	if code, _ := owner.post("/admin/sso/link-allow-all", url.Values{"domain": {"acme.example"}, "company": {acme}}); code != http.StatusBadRequest {
		t.Fatalf("a domain and a company: %d", code)
	}
	owner.get("/admin/sso")
	if code, _ := owner.post("/admin/sso/link-withdraw-all", url.Values{"company": {acme}, "csrf": {"x"}}); code != http.StatusForbidden {
		t.Fatalf("a withdrawal without the form's token: %d", code)
	}
	owner.get("/admin/sso")
	if code, body := owner.post("/admin/sso/link-withdraw-all", url.Values{"company": {acme}}); code != http.StatusOK ||
		!strings.Contains(body, "Consents withdrawn: 1.") || strings.Contains(body, "Withdraw the consents") {
		t.Fatalf("withdrawn at once: %d %.6000s", code, body)
	}
	if _, body := owner.get("/admin"); strings.Contains(body, "linking to SSO allowed until") {
		t.Fatalf("Stan's consent after the withdrawal: %.4000s", body)
	}
}
