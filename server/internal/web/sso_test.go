package web

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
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
