package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// A company's administrators add its event receivers on a page of their own: the secret shown once, a field refused
// said, removed; the alerts' webhooks listed with them; a person sees no such page.
func TestReceiversPage(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	c := "/c/" + acme

	if code, body := owner.get(c + "/receivers"); code != http.StatusOK || !strings.Contains(body, "No receivers yet.") ||
		!strings.Contains(body, `name="types" value="audit" checked`) {
		t.Fatalf("the page: %d %.3000s", code, body)
	}
	if code, body := owner.post(c+"/receivers", url.Values{"name": {"SIEM"}, "url": {"http://siem.example.com"}, "types": {"alert"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "The address is an https:// one") {
		t.Fatalf("a bad address: %d %.3000s", code, body)
	}
	if code, body := owner.post(c+"/receivers", url.Values{"name": {"SIEM"}, "url": {"https://siem.example.com/in"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "Choose at least one type") {
		t.Fatalf("no types: %d %.3000s", code, body)
	}
	code, body := owner.post(c+"/receivers", url.Values{"name": {"SIEM"}, "url": {"https://siem.example.com/in"}, "types": {"alert", "audit"}})
	if code != http.StatusOK || !strings.Contains(body, "copy it now") || !regexp.MustCompile(`<code class="secret">[A-Za-z0-9_-]{43}</code>`).MatchString(body) {
		t.Fatalf("added: %d %.3000s", code, body)
	}
	if code, body := owner.get(c + "/receivers"); code != http.StatusOK || !strings.Contains(body, "https://siem.example.com/in") ||
		strings.Contains(body, `class="secret"`) || !strings.Contains(body, "alerts, audit log") {
		t.Fatalf("the list: %d %.3000s", code, body)
	}
	for _, try := range []func() (int, string){
		func() (int, string) { return person.get(c + "/receivers") },
		func() (int, string) {
			return person.post(c+"/receivers", url.Values{"name": {"X"}, "url": {"https://x.example.com"}, "types": {"alert"}})
		},
	} {
		if code, _ := try(); code != http.StatusForbidden {
			t.Errorf("a person: %d", code)
		}
	}
	id := regexp.MustCompile(`/receivers/([0-9a-f-]{36})/remove`).FindStringSubmatch(owner.last)
	if id == nil {
		t.Fatalf("no remove: %.3000s", owner.last)
	}
	if code, body := owner.post(c+"/receivers/"+id[1]+"/remove", nil); code != http.StatusOK || !strings.Contains(body, "No receivers yet.") {
		t.Fatalf("removed: %d %.3000s", code, body)
	}
	if _, body := owner.get(c); !strings.Contains(body, "receiver.add") || !strings.Contains(body, "receiver.remove") {
		t.Fatalf("the audit log: %.6000s", body)
	}
}
