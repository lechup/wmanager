package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/servertest"
)

// The daily inventory reaches the server: the newest kept, each changed value with its old and new, a section the
// computer couldn't read kept as it was; a report the server won't take not given again.
func TestInventoryThroughServer(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Inventory = filepath.Join(t.TempDir(), "inventory.json")
	write := func(body string, at time.Time) {
		if err := os.WriteFile(a.Inventory, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(a.Inventory, at, at)
	}
	day := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	write(`{"version":1,"at":"2026-11-30T12:00:00Z","inventory":{"system":{"build":"26100.2314","ram_gb":16},`+
		`"programs":{"7-Zip 24.08 (x64)":{"version":"24.08","publisher":"Igor Pavlov"},"Mozilla Firefox":{"version":"133.0.3"}},`+
		`"local_admins":["PC\\Administrator"]},"now":{"uptime_days":1.5},"errors":{}}`, day)
	a.shipInventory(ctx)
	r, changes := srv.Inventory(acme.admin, acme.id, a.Identity.Computer)
	if r == nil || len(changes) != 0 || r.Now["uptime_days"] != 1.5 || !r.SaidAt.Equal(day) {
		t.Fatalf("the first report: %+v %v", r, changes)
	}

	// The next day: a program updated, one removed, an administrator added; the system not read
	write(`{"version":1,"at":"2026-12-01T12:00:00Z","inventory":{"programs":{"7-Zip 24.08 (x64)":{"version":"24.09","publisher":"Igor Pavlov"}},`+
		`"local_admins":["PC\\Administrator","PC\\jan"]},"now":{},"errors":{"system":"Access denied"}}`, day.Add(24*time.Hour))
	a.shipInventory(ctx)
	r, changes = srv.Inventory(acme.admin, acme.id, a.Identity.Computer)
	var got []string
	for _, c := range changes {
		got = append(got, c.Kind+" "+strings.Join(c.Path, "/"))
	}
	slices.Sort(got)
	want := []string{"changed local_admins", "changed programs/7-Zip 24.08 (x64)/version", "removed programs/Mozilla Firefox/version"}
	if !slices.Equal(got, want) {
		t.Fatalf("the changes: %v", got)
	}
	if sys, _ := r.Inventory["system"].(map[string]any); sys["build"] != "26100.2314" || r.Errors["system"] != "Access denied" {
		t.Fatalf("the section not read: %+v", r)
	}
	for _, c := range changes {
		if c.Kind == "changed" && c.Path[0] == "programs" && (c.Old != "24.08" || c.New != "24.09") {
			t.Fatalf("the change: %+v", c)
		}
	}

	// A report the server won't take: not given again until the payload writes another
	write(`{"version":2,"inventory":{}}`, day.Add(48*time.Hour))
	a.shipInventory(ctx)
	if !a.reported.Equal(day.Add(48 * time.Hour)) {
		t.Fatal("a report the server won't take is given again")
	}
}
