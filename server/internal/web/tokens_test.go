package web

import (
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var apiTokenRe = regexp.MustCompile(`<code class="secret">(wmapi_[A-Za-z0-9_-]{43})</code>`)

// A company's administrators make its API tokens on a page of their own: a token refused for a field is said, one
// made is shown once and works with the API, removed it doesn't; a person sees no such page.
func TestTokensPage(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	c := "/c/" + acme

	if code, body := owner.get(c + "/tokens"); code != http.StatusOK || !strings.Contains(body, "No tokens yet.") ||
		!strings.Contains(body, `name="rights" value="data" checked`) || !strings.Contains(body, `name="units" value="all" checked`) {
		t.Fatalf("the page: %d %.4000s", code, body)
	}
	end := e.clock.now().AddDate(0, 1, 0).Format("2006-01-02")
	for field, form := range map[string]url.Values{
		"Give the token a name":         {"name": {""}, "rights": {"data"}, "units": {"all"}, "expires": {end}},
		"Choose one right or more":      {"name": {"SIEM"}, "units": {"all"}, "expires": {end}},
		"Choose all units, or at least": {"name": {"SIEM"}, "rights": {"data"}, "units": {"some"}, "expires": {end}},
		"Addresses are IPv4 ones":       {"name": {"SIEM"}, "rights": {"data"}, "units": {"all"}, "expires": {end}, "addresses": {"2001:db8::1"}},
		"The end is a date after today": {"name": {"SIEM"}, "rights": {"data"}, "units": {"all"}, "expires": {"2020-01-01"}},
		"Actions need the right":        {"name": {"SIEM"}, "rights": {"data"}, "units": {"all"}, "expires": {end}, "actions": {"restart"}},
	} {
		if code, body := owner.post(c+"/tokens", form); code != http.StatusBadRequest || !strings.Contains(body, field) {
			t.Errorf("%s: %d %.3000s", field, code, body)
		}
	}
	code, body := owner.post(c+"/tokens", url.Values{"name": {"SIEM"}, "rights": {"data"}, "units": {"all"}, "expires": {end},
		"addresses": {"127.0.0.1\n10.0.0.0/8"}})
	m := apiTokenRe.FindStringSubmatch(body)
	if code != http.StatusOK || m == nil || !strings.Contains(body, "The token SIEM: copy it now") {
		t.Fatalf("made: %d %.4000s", code, body)
	}
	secret := m[1]
	if code, body := owner.get(c + "/tokens"); code != http.StatusOK || strings.Contains(body, secret) || !strings.Contains(body, "SIEM") ||
		!strings.Contains(body, "127.0.0.1/32") || !strings.Contains(body, "never") {
		t.Fatalf("the list: %d %.4000s", code, body)
	}
	if code, _ := owner.post(c+"/tokens", url.Values{"name": {"SIEM"}, "rights": {"data"}, "units": {"all"}, "expires": {end}}); code != http.StatusBadRequest ||
		!strings.Contains(owner.last, "The company has a token of that name.") {
		t.Fatalf("a name taken: %d", code)
	}

	// It works with the API, from its addresses (the test's client is 127.0.0.1)
	call := func() (int, string) {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/v1/token", nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := call(); code != http.StatusOK || !strings.Contains(body, `"name":"SIEM"`) || !strings.Contains(body, `"name":"Acme"`) {
		t.Fatalf("the API: %d %s", code, body)
	}

	// A person sees no such page
	for _, try := range []func() (int, string){
		func() (int, string) { return person.get(c + "/tokens") },
		func() (int, string) {
			return person.post(c+"/tokens", url.Values{"name": {"x"}, "rights": {"data"}, "expires": {end}})
		},
	} {
		if code, _ := try(); code != http.StatusForbidden {
			t.Errorf("a person: %d", code)
		}
	}

	// Removed, it works no more
	owner.get(c + "/tokens")
	id := regexp.MustCompile(`/tokens/([0-9a-f-]{36})/remove`).FindStringSubmatch(owner.last)
	if id == nil {
		t.Fatalf("no remove: %.3000s", owner.last)
	}
	if code, body := owner.post(c+"/tokens/"+id[1]+"/remove", nil); code != http.StatusOK || !strings.Contains(body, "the token works no more") {
		t.Fatalf("removed: %d %.3000s", code, body)
	}
	if code, _ := call(); code != http.StatusUnauthorized {
		t.Fatalf("the API after: %d", code)
	}
	// Both in the audit log
	if _, body := owner.get(c); !strings.Contains(body, "token.make") || !strings.Contains(body, "token.remove") {
		t.Fatalf("the audit log: %.6000s", body)
	}
}
