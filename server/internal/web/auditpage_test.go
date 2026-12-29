package web

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// The company's page shows the newest 100 entries of its audit log and when the chain was last checked whole, a
// chain with an old entry changed broken at its first view; the export has every entry; the owner's page shows the
// server's chain.
func TestAuditPages(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	owner.post("/admin/company", url.Values{"name": {"Beta"}})
	acme, beta, me := owner.idOf("Acme"), owner.idOf("Beta"), owner.idOf("owner@example.com")
	for _, c := range []string{acme, beta} {
		owner.post("/admin/member", url.Values{"company": {c}, "account": {me}, "role": {"admin"}})
		for i := range 150 {
			if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
				_, err := audit.Append(ctx, tx, audit.CompanyChain(c), c, "system", "test.event", map[string]any{"i": i})
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	code, body := owner.get("/c/" + acme)
	m := regexp.MustCompile(`The chain is whole: (\d+) entries`).FindStringSubmatch(body)
	if code != http.StatusOK || m == nil || !strings.Contains(body, "The chain was last checked whole on ") ||
		strings.Count(body, "<td>test.event</td>") != 100 {
		t.Fatalf("the company's page: %d, %d entries shown", code, strings.Count(body, "<td>test.event</td>"))
	}
	total, _ := strconv.Atoi(m[1])
	for _, kind := range []string{"json", "csv"} {
		resp, err := owner.c.Get(e.srv.URL + "/c/" + acme + "/audit." + kind)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		lines := strings.Count(string(b), "\n")
		if kind == "csv" {
			lines-- // its header
		}
		if resp.StatusCode != http.StatusOK || lines != total || total < 150 ||
			!strings.Contains(resp.Header.Get("Content-Disposition"), "audit-"+acme+"."+map[string]string{"json": "jsonl", "csv": "csv"}[kind]) {
			t.Fatalf("the %s export: %d, %d lines of %d, %q", kind, resp.StatusCode, lines, total, resp.Header.Get("Content-Disposition"))
		}
	}

	su := storetest.Superuser(t, e.panel.Store)
	defer su.Close(ctx)
	su.Exec(ctx, `SET session_replication_role = replica`)
	if tag, err := su.Exec(ctx, `UPDATE audit_log SET entry = convert_to(replace(convert_from(entry, 'UTF8'), '"action":"test.event"',
	                             '"action":"test.other"'), 'UTF8') WHERE chain = $1 AND seq = 5`, audit.CompanyChain(beta)); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("changing an old entry: %v", err)
	}
	if code, body := owner.get("/c/" + beta); code != http.StatusOK || !strings.Contains(body, "The chain is broken") {
		t.Fatalf("a chain changed, at its first view: %d", code)
	}

	if code, body := owner.get("/admin"); code != http.StatusOK || !strings.Contains(body, "<td>company.create</td>") {
		t.Fatalf("the owner's page: %d", code)
	}
}
