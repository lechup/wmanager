package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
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
		!strings.Contains(body, `name="loki" min="7" max="90" value="90"`) || !strings.Contains(body, "Job and action runs, with their output") ||
		!strings.Contains(body, "once they are older than its limit (30 days by default)") {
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
		{"diagnostics", "1", "30"}, {"leavers", "30", "3650"}, {"devices", "30", "730"},
		{"checks", "7", "365"}, {"activity_sums", "90", "1825"}} {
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

// The audit log's period (26b): set in the next state's draft from the company's retention page, once every computer's
// agent takes it; the server's own, on the owner's page.
func TestAuditKeepPages(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	c := "/c/" + acme
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	next := func() verify.StateDraft {
		t.Helper()
		n, err := statements.NextState(ctx, e.panel.Store, me, acme, e.panel.draftDefaults())
		if err != nil {
			t.Fatal(err)
		}
		return n.Draft
	}
	seen := func() string {
		t.Helper()
		m := regexp.MustCompile(`name="seen" value="([0-9a-f]+)"`).FindStringSubmatch(owner.last)
		if m == nil {
			return "00"
		}
		return m[1]
	}

	// A computer of v1.2 refuses a state with it: not offered, and refused
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $3, '\x00', 'OFFICE-01', 4), ($2, $3, '\x00', 'OFFICE-02', 3)`,
		strings.Repeat("a", 64), strings.Repeat("b", 64), acme)
	if code, body := owner.get(c + "/retention"); code != http.StatusOK || !strings.Contains(body, "The signed state keeps the audit log whole.") ||
		!strings.Contains(body, "1 of the 2 computers have an agent older than v1.3") || strings.Contains(body, `name="audit_keep"`) {
		t.Fatalf("not offered: %d %.4000s", code, body)
	}
	if code, body := owner.post(c+"/state/audit", url.Values{"seen": {seen()}, "audit_keep": {"800"}}); code != http.StatusConflict ||
		!strings.Contains(body, "Not every computer&#39;s agent takes") || next().AuditKeep != 0 {
		t.Fatalf("refused: %d %.4000s", code, body)
	}

	// Every computer takes it
	exec(`UPDATE computers SET state_level = 4`)
	owner.get(c + "/retention")
	if !strings.Contains(owner.last, `name="audit_keep" min="730" max="36600" value=""`) {
		t.Fatalf("offered: %.4000s", owner.last)
	}
	if code, body := owner.post(c+"/state/audit", url.Values{"seen": {seen()}, "audit_keep": {"729"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, "The audit log&#39;s period is 730 days or more") || next().AuditKeep != 0 {
		t.Fatalf("729 days: %d %.4000s", code, body)
	}
	if code, body := owner.post(c+"/state/audit", url.Values{"seen": {seen()}, "audit_keep": {"800"}}); code != http.StatusOK ||
		!strings.Contains(body, "The period is in the next state&#39;s draft") || !strings.Contains(body, `value="800"`) || next().AuditKeep != 800 {
		t.Fatalf("set: %d %.4000s", code, body)
	}
	if code, _ := owner.post(c+"/state/audit", url.Values{"seen": {"00"}, "audit_keep": {"900"}}); code != http.StatusConflict || next().AuditKeep != 800 {
		t.Fatalf("a draft changed since: %d", code)
	}
	// A computer of v1.2 enrolled after: the state's page warns
	exec(`UPDATE computers SET state_level = 3 WHERE name = 'OFFICE-02'`)
	if _, body := owner.get(c + "/state"); !strings.Contains(body, "1 of the 2 computers have an agent older than v1.3, which refuses") {
		t.Fatalf("the state's warning: %.4000s", body)
	}
	// Kept whole again: always allowed
	owner.get(c + "/retention")
	if code, _ := owner.post(c+"/state/audit", url.Values{"seen": {seen()}, "audit_keep": {""}}); code != http.StatusOK || next().AuditKeep != 0 {
		t.Fatalf("whole: %d", code)
	}

	// The server's own: on the owner's page
	owner.get("/admin/retention")
	form := url.Values{"billing_years": {"5"}}
	for _, k := range []struct{ kind, least, most string }{{"runs", "30", "1825"}, {"loki", "7", "90"}, {"events", "90", "1825"},
		{"inventory", "90", "1825"}, {"alerts", "30", "730"}, {"addresses", "30", "365"}, {"reports", "365", "3650"},
		{"diagnostics", "1", "30"}, {"leavers", "30", "3650"}, {"devices", "30", "730"},
		{"checks", "7", "365"}, {"activity_sums", "90", "1825"}} {
		form.Set("least_"+k.kind, k.least)
		form.Set("most_"+k.kind, k.most)
	}
	form.Set("audit_days", "500")
	if code, body := owner.post("/admin/retention", form); code != http.StatusBadRequest || !strings.Contains(body, "The server&#39;s audit log is kept 730 days") {
		t.Fatalf("500 days: %d %.4000s", code, body)
	}
	form.Set("audit_days", "1000")
	if code, body := owner.post("/admin/retention", form); code != http.StatusOK || !strings.Contains(body, `name="audit_days" min="730" max="36600" value="1000"`) {
		t.Fatalf("1000 days: %d %.4000s", code, body)
	}
	if lim, err := retention.OwnerLimits(ctx, e.panel.Store, me, 0); err != nil || lim.AuditDays != 1000 {
		t.Fatalf("kept: %+v %v", lim, err)
	}
}
