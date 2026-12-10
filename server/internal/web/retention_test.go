package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A company's administrators set its periods within the owner's limits, which the owner sets on a page of the
// owner's; a period out of them is refused and said; a person sees neither page.
func TestRetentionPages(t *testing.T) {
	e := setup(t)
	e.panel.LokiKeep = 90
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	c := "/c/" + acme

	if code, body := owner.get(c + "/retention"); code != http.StatusOK || !strings.Contains(body, `name="runs" min="30" max="1825" value="365"`) ||
		!strings.Contains(body, `name="loki" min="7" max="90" value="90"`) || !strings.Contains(body, "Job and action runs, with their output") {
		t.Fatalf("the company's page: %d %.4000s", code, body)
	}
	if code, body := owner.post(c+"/retention", url.Values{"runs": {"30"}, "loki": {"7"}, "events": {"365"}}); code != http.StatusOK ||
		!strings.Contains(body, "Saved") || !strings.Contains(body, `name="runs" min="30" max="1825" value="30"`) ||
		!strings.Contains(body, `name="loki" min="7" max="90" value="7"`) {
		t.Fatalf("saved: %d %.4000s", code, body)
	}
	if code, body := owner.post(c+"/retention", url.Values{"runs": {"10"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "Job and action runs, with their output: choose a period within the allowed range.") ||
		!strings.Contains(body, `value="10" required aria-label="Job and action runs, with their output" aria-invalid="true"`) {
		t.Fatalf("refused: %d %.4000s", code, body)
	}
	if code, _ := person.get(c + "/retention"); code != http.StatusForbidden {
		t.Errorf("a person's page: %d", code)
	}
	if code, _ := person.post(c+"/retention", url.Values{"runs": {"30"}}); code != http.StatusForbidden {
		t.Errorf("a person's save: %d", code)
	}

	// The owner's limits: a least past the company's choice clamps it
	if code, body := owner.get("/admin/retention"); code != http.StatusOK || !strings.Contains(body, `name="least_runs" min="1" max="36600" value="30"`) ||
		!strings.Contains(body, `name="most_loki" min="1" max="90" value="90"`) || !strings.Contains(body, "keeps the lines 90 days") {
		t.Fatalf("the owner's page: %d %.4000s", code, body)
	}
	form := url.Values{"billing_years": {"7"}}
	for _, k := range []struct{ kind, least, most string }{{"runs", "60", "400"}, {"loki", "7", "90"}, {"events", "90", "1825"},
		{"inventory", "90", "1825"}, {"alerts", "30", "730"}, {"addresses", "30", "365"}, {"reports", "365", "3650"},
		{"diagnostics", "1", "30"}, {"leavers", "30", "3650"}} {
		form.Set("least_"+k.kind, k.least)
		form.Set("most_"+k.kind, k.most)
	}
	if code, body := owner.post("/admin/retention", form); code != http.StatusOK || !strings.Contains(body, `name="least_runs" min="1" max="36600" value="60"`) ||
		!strings.Contains(body, `name="billing_years" min="1" max="100" value="7"`) {
		t.Fatalf("the owner's save: %d %.4000s", code, body)
	}
	if _, body := owner.get(c + "/retention"); !strings.Contains(body, `name="runs" min="60" max="400" value="60"`) || !strings.Contains(body, "(now 7)") {
		t.Errorf("clamped: %.4000s", body)
	}
	form.Set("most_loki", "91")
	if code, body := owner.post("/admin/retention", form); code != http.StatusBadRequest || !strings.Contains(body, "The computers&#39; logs in the server&#39;s Loki: the least") {
		t.Errorf("a most past Loki's: %d %.4000s", code, body)
	}
	form.Set("most_loki", "90")
	form.Set("billing_years", "0")
	if code, body := owner.post("/admin/retention", form); code != http.StatusBadRequest || !strings.Contains(body, "The years for billing: 1 to 100.") {
		t.Errorf("no years: %d %.4000s", code, body)
	}
	if code, _ := person.get("/admin/retention"); code != http.StatusNotFound {
		t.Errorf("a person's owner page: %d", code)
	}
}
