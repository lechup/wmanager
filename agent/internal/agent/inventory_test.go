package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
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

	// A section it couldn't read keeps its values, even when the report has some of them (an error only written)
	write(`{"version":1,"at":"2026-12-02T12:00:00Z","inventory":{"system":{"build":""},"programs":{"7-Zip 24.08 (x64)":{"version":"24.09","publisher":"Igor Pavlov"}},`+
		`"local_admins":["PC\\Administrator","PC\\jan"]},"errors":{"system":"WMI"}}`, day.Add(36*time.Hour))
	a.shipInventory(ctx)
	if r, ch := srv.Inventory(acme.admin, acme.id, a.Identity.Computer); len(ch) != 3 || r.Inventory["system"].(map[string]any)["build"] != "26100.2314" {
		t.Fatalf("a section in errors: %v %v", r.Inventory["system"], len(ch))
	}

	// A path in a section not read (a user's profile not signed in) keeps its values; the others change
	write(`{"version":1,"at":"2026-12-02T18:00:00Z","inventory":{"user_programs":{"C:\\Users\\anna":{"Zoom":{"version":"6.2"}},"C:\\Users\\jan":{"Teams":{"version":"1"}}}},"errors":{}}`, day.Add(37*time.Hour))
	a.shipInventory(ctx)
	write(`{"version":1,"at":"2026-12-02T19:00:00Z","inventory":{"user_programs":{"C:\\Users\\anna":{"Zoom":{"version":"6.3"}}}},"errors":{"user_programs/C:\\Users\\jan":"not signed in"}}`, day.Add(38*time.Hour))
	a.shipInventory(ctx)
	r, _ = srv.Inventory(acme.admin, acme.id, a.Identity.Computer)
	if up := r.Inventory["user_programs"].(map[string]any); up[`C:\Users\jan`] == nil || up[`C:\Users\anna`].(map[string]any)["Zoom"].(map[string]any)["version"] != "6.3" {
		t.Fatalf("a profile not read: %v", up)
	}

	// The server's own pace: one report in inventory.Every. One given sooner isn't kept: given again InventoryRetry
	// later (not before), then kept (an employee's account read at once isn't lost for a day; v1.3, requirement 31)
	srv.SetInventoryEvery(0)
	a.Clock, a.Client.Now = srv.Now, srv.Now // the requests signed at the server's time, as it moves
	sooner := `{"version":1,"at":"2026-12-03T12:00:00Z","inventory":{"local_admins":[]},"errors":{}}`
	write(sooner, day.Add(40*time.Hour))
	a.shipInventory(ctx)
	if r, _ := srv.Inventory(acme.admin, acme.id, a.Identity.Computer); r.Inventory["user_programs"] == nil || a.reported.Equal(day.Add(40*time.Hour)) {
		t.Fatal("a report sooner than the server takes them: kept, or taken as given")
	}
	srv.Advance(InventoryRetry - time.Minute)
	a.shipInventory(ctx)
	if a.reported.Equal(day.Add(40 * time.Hour)) {
		t.Fatal("given again before InventoryRetry")
	}
	srv.Advance(time.Minute)
	a.shipInventory(ctx)
	if r, _ := srv.Inventory(acme.admin, acme.id, a.Identity.Computer); r.Inventory["user_programs"] != nil || !a.reported.Equal(day.Add(40*time.Hour)) {
		t.Fatal("a report not kept: not given again past the server's hour")
	}
	// The same one again (written anew): not kept, given once more, then left
	srv.Advance(time.Minute) // a request signed later than the last
	write(sooner, day.Add(41*time.Hour))
	a.shipInventory(ctx)
	srv.Advance(InventoryRetry)
	a.shipInventory(ctx)
	if !a.reported.Equal(day.Add(41 * time.Hour)) {
		t.Fatal("the same report not kept twice: given again")
	}
	srv.Advance(time.Minute)
	srv.SetInventoryEvery(time.Nanosecond)

	// Many changes at once: one change says how many
	var many []string
	for i := range 2100 {
		many = append(many, fmt.Sprintf(`"p%d":{"version":"1"}`, i))
	}
	write(`{"version":1,"at":"2026-12-04T12:00:00Z","inventory":{"programs":{`+strings.Join(many, ",")+`}},"errors":{}}`, day.Add(44*time.Hour))
	a.shipInventory(ctx)
	if _, ch := srv.Inventory(acme.admin, acme.id, a.Identity.Computer); ch[0].Kind != "many" || ch[0].New.(float64) < 2100 {
		t.Fatalf("many changes: %+v", ch[0])
	}

	// A report the server won't take: not given again until the payload writes another
	write(`{"version":2,"inventory":{}}`, day.Add(48*time.Hour))
	a.shipInventory(ctx)
	if !a.reported.Equal(day.Add(48 * time.Hour)) {
		t.Fatal("a report the server won't take is given again")
	}
}

// The network adapters (v1.4) go in the report's now as the agent reads them as it gives it, and when they can't be
// read, their error goes in its errors, so the server keeps what it had; a report that isn't an object goes as written.
func TestInventoryAdapters(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Inventory = filepath.Join(t.TempDir(), "inventory.json")
	srv.SetInventoryEvery(time.Nanosecond)
	write := func(body string, at time.Time) {
		if err := os.WriteFile(a.Inventory, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(a.Inventory, at, at)
	}
	office := agentproto.Adapter{Kind: agentproto.AdapterCable, IPv4: []string{"192.168.10.20/24"}, Gateway: "192.168.10.1",
		GatewayMAC: "00:16:3e:77:00:01", DNSSuffix: "office.example"}
	var readErr error
	a.ReadAdapters = func() (map[string]agentproto.Adapter, error) {
		return map[string]agentproto.Adapter{"00:16:3e:77:01:22": office}, readErr
	}
	day := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	write(`{"version":1,"at":"2026-12-18T12:00:00Z","inventory":{"system":{"build":"26100.1"}},"now":{"uptime_days":2},"errors":{}}`, day)
	a.shipInventory(ctx)
	r, _ := srv.Inventory(acme.admin, acme.id, a.Identity.Computer)
	ad, _ := r.Now["adapters"].(map[string]any)
	cable, _ := ad["00:16:3e:77:01:22"].(map[string]any)
	if r.Now["uptime_days"] != 2.0 || cable["gateway_mac"] != "00:16:3e:77:00:01" || cable["kind"] != "cable" ||
		cable["dns_suffix"] != "office.example" || cable["ssid"] != nil {
		t.Fatalf("the adapters in now: %+v", r.Now)
	}

	// Not read: the error in errors, now without them
	srv.Advance(time.Minute)
	readErr = fmt.Errorf("GetAdaptersAddresses: no memory")
	write(`{"version":1,"at":"2026-12-19T12:00:00Z","inventory":{"system":{"build":"26100.1"}},"now":{"uptime_days":3}}`, day.Add(24*time.Hour))
	a.shipInventory(ctx)
	r, _ = srv.Inventory(acme.admin, acme.id, a.Identity.Computer)
	if r.Errors["adapters"] != "GetAdaptersAddresses: no memory" || r.Now["adapters"] != nil || r.Now["uptime_days"] != 3.0 {
		t.Fatalf("the adapters not read: %+v %+v", r.Now, r.Errors)
	}

	readErr = nil
	for _, report := range []string{`[1,2]`, `{"now":[1]}`, `not json`, `null`} {
		if got := string(a.withAdapters([]byte(report))); got != report {
			t.Errorf("%s: given as %s", report, got)
		}
	}
}
