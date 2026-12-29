package web

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// A company's audit log of some MB, its export (JSON lines, CSV) read slowly, for longer than the server's read and
// write timeouts: it arrives whole, as the chain exports.
func TestAuditExportReadSlowly(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	padding := strings.Repeat("an entry of some size ", 100<<10/22)
	if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for i := range 32 {
			if _, err := audit.Append(ctx, tx, audit.CompanyChain(acme), acme, "system", "test.event",
				map[string]any{"i": i, "padding": padding}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	recs, anchor, err := audit.ReadUnchecked(ctx, e.panel.Store, store.Who{Account: me}, audit.CompanyChain(acme))
	if err != nil {
		t.Fatal(err)
	}
	var asJSON, asCSV bytes.Buffer
	if err := audit.ExportJSON(&asJSON, anchor, recs); err != nil {
		t.Fatal(err)
	}
	if err := audit.ExportCSV(&asCSV, recs); err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[string][]byte{"json": asJSON.Bytes(), "csv": asCSV.Bytes()} {
		if len(want) < 3<<20 {
			t.Fatalf("the %s export: %d bytes only", kind, len(want))
		}
		code, got, err := newSlowPanel(owner).do(http.MethodGet, "/c/"+acme+"/audit."+kind, "", nil)
		if err != nil || code != http.StatusOK || !bytes.Equal(got, want) {
			t.Fatalf("the %s export read slowly: %d, %d bytes of %d, %v", kind, code, len(got), len(want), err)
		}
	}
}
