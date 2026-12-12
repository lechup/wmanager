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

// A syslog receiver over TLS: its address and format checked, the client certificate the server made shown to put on
// the SIEM, until when, and a new one made in one click; a person makes none.
func TestSyslogReceiverPage(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	c := "/c/" + acme

	add := url.Values{"kind": {"syslog"}, "name": {"SIEM"}, "address": {"siem.example.com"}, "format": {"cef"}, "types": {"alert"}, "cert": {"1"}}
	if code, body := owner.post(c+"/receivers", add); code != http.StatusBadRequest || !strings.Contains(body, "The address is a host and a port") ||
		!strings.Contains(body, `value="syslog" checked`) {
		t.Fatalf("a bad address: %d %.3000s", code, body)
	}
	add.Set("address", "siem.example.com:6514")
	add.Set("format", "leef")
	if code, body := owner.post(c+"/receivers", add); code != http.StatusBadRequest || !strings.Contains(body, "Choose JSON or CEF") {
		t.Fatalf("a bad format: %d %.3000s", code, body)
	}
	add.Set("format", "cef")
	code, body := owner.post(c+"/receivers", add)
	cert := regexp.MustCompile(`(?s)<div class="ok" role="status"><p>[^<]*</p><pre>(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)`).FindStringSubmatch(body)
	if code != http.StatusOK || cert == nil || strings.Contains(body, "PRIVATE KEY") || !strings.Contains(body, "siem.example.com:6514") ||
		!strings.Contains(body, "Syslog over TLS (RFC 5425) cef") || !strings.Contains(body, "checked against the system&#39;s roots") ||
		!strings.Contains(body, `<span class="muted">client certificate until`) {
		t.Fatalf("added: %d %.4000s", code, body)
	}
	id := regexp.MustCompile(`/receivers/([0-9a-f-]{36})/cert`).FindStringSubmatch(body)
	if id == nil {
		t.Fatalf("no new certificate: %.4000s", body)
	}
	if code, _ := person.post(c+"/receivers/"+id[1]+"/cert", nil); code != http.StatusForbidden {
		t.Fatalf("a person's new certificate: %d", code)
	}
	code, body = owner.post(c+"/receivers/"+id[1]+"/cert", nil)
	again := regexp.MustCompile(`(?s)<div class="ok" role="status"><p>[^<]*</p><pre>(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)`).FindStringSubmatch(body)
	if code != http.StatusOK || again == nil || again[1] == cert[1] || strings.Contains(body, cert[1]) {
		t.Fatalf("a new certificate: %d %.4000s", code, body)
	}
	if code, _ := owner.post(c+"/receivers/00000000-0000-0000-0000-000000000000/cert", nil); code != http.StatusNotFound {
		t.Fatalf("no such receiver: %d", code)
	}
	if _, body := owner.get(c); !strings.Contains(body, "receiver.cert") {
		t.Fatalf("the audit log: %.6000s", body)
	}
}

// An OpenTelemetry receiver: its headers' names listed, never their values; a header the server sets refused.
func TestOTLPReceiverPage(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	c := "/c/" + acme

	add := url.Values{"kind": {"otlp"}, "name": {"Collector"}, "url": {"https://otel.example.com:4318"}, "types": {"alert"},
		"headers": {"X-Scope-OrgID: other"}}
	if code, body := owner.post(c+"/receivers", add); code != http.StatusBadRequest || !strings.Contains(body, "X-Scope-OrgID are the server") ||
		!strings.Contains(body, `value="otlp" checked`) {
		t.Fatalf("a refused header: %d %.3000s", code, body)
	}
	add.Set("headers", "Authorization: Bearer s3cret-token")
	code, body := owner.post(c+"/receivers", add)
	if code != http.StatusOK || strings.Contains(body, "s3cret") || !strings.Contains(body, "https://otel.example.com:4318/v1/logs") ||
		!strings.Contains(body, "OpenTelemetry (OTLP over HTTP)") || !strings.Contains(body, "headers: <code>Authorization</code>") {
		t.Fatalf("added: %d %.4000s", code, body)
	}
	if _, body := owner.get(c + "/receivers"); strings.Contains(body, "s3cret") {
		t.Fatalf("a header's value shown: %.4000s", body)
	}
	id := regexp.MustCompile(`/receivers/([0-9a-f-]{36})/headers`).FindStringSubmatch(owner.last)
	if id == nil {
		t.Fatalf("no new headers: %.4000s", owner.last)
	}
	if code, body := owner.post(c+"/receivers/"+id[1]+"/headers", url.Values{"headers": {"Content-Range: x"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "X-Scope-OrgID are the server") {
		t.Fatalf("a refused new header: %d %.3000s", code, body)
	}
	code, body = owner.post(c+"/receivers/"+id[1]+"/headers", url.Values{"headers": {"X-Api-Key: n3w-key"}})
	if code != http.StatusOK || strings.Contains(body, "n3w-key") || !strings.Contains(body, "headers: <code>X-Api-Key</code>") ||
		!strings.Contains(body, "headers are replaced") {
		t.Fatalf("new headers: %d %.4000s", code, body)
	}
}
