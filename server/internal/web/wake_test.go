package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// The wake action in the panel (v1.4, part 17b): offered among the next state's actions once every computer takes
// networks, its senders the default groups at first; put in with the groups that send it and those it may wake
// (both needed), saying how many it may wake and how many have no MAC address; the state's page shows each
// computer's MAC address and how many differ from their inventories, with a button that takes them; a person never.
func TestWakeEditor(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	desk, laptop := strings.Repeat("d1", 32), strings.Repeat("e2", 32)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $3, '\x00', 'DESK-07'), ($2, $3, '\x01', 'LAPTOP-02')`,
		desk, laptop, acme)
	inventory := func(mac string) {
		exec(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		      VALUES ($1, $2, now(), now(), '{}', jsonb_build_object('adapters', jsonb_build_object($3::text, '{"kind": "cable", "ipv4": []}'::jsonb)), '{}')
		      ON CONFLICT (computer_id) DO UPDATE SET now = excluded.now`, desk, acme, mac)
	}
	inventory("00:16:3e:00:00:42") // (the laptop's has none: no MAC address)
	def := e.panel.draftDefaults()
	n, err := statements.NextState(ctx, e.panel.Store, me, acme, def)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := statements.EditNext(ctx, e.panel.Store, me, acme, n.Seen, def, func(d *verify.StateDraft) error {
		for _, g := range []string{"office", "desks"} {
			if err := statements.AddGroup(d, g, strings.Repeat("c", 64)); err != nil {
				return err
			}
		}
		d.Default = []string{"office"}
		return errorsJoin(statements.SetComputer(d, desk, "DESK-07", true, []string{"desks"}),
			statements.SetComputer(d, laptop, "LAPTOP-02", true, []string{"desks"}))
	}); err != nil {
		t.Fatal(err)
	}
	c := "/c/" + acme
	seen := func() string { return seenRe.FindStringSubmatch(owner.last)[1] }

	// Old agents: said, and refused
	owner.get(c + "/state/actions")
	if !strings.Contains(owner.last, "Wake-on-LAN (wake)") || !strings.Contains(owner.last, "2 of 2 computers have an agent that doesn") ||
		!strings.Contains(owner.last, `name="groups" value="office" checked`) || strings.Contains(owner.last, `name="targets" value="desks" checked`) {
		t.Fatalf("offered: %.8000s", owner.last)
	}
	wake := func(groups, targets []string) int {
		t.Helper()
		code, _ := owner.post(c+"/state/wake", url.Values{"seen": {seen()}, "groups": groups, "targets": targets, "per_hour": {"10"}})
		return code
	}
	if code := wake([]string{"office"}, []string{"desks"}); code != http.StatusConflict ||
		!strings.Contains(owner.last, `<p class="error" role="alert">2 of 2 computers have an agent that doesn&#39;t take networks yet`) {
		t.Fatalf("old agents: %d %.4000s", code, owner.last)
	}
	exec(`UPDATE computers SET state_level = $1 WHERE company_id = $2`, verify.NetworksLevel, acme)
	owner.get(c + "/state/actions")
	if code := wake([]string{"office"}, nil); code != http.StatusBadRequest || !strings.Contains(owner.last, "those whose computers it may wake") {
		t.Fatalf("no targets: %d", code)
	}
	if code := wake([]string{"office"}, []string{"desks"}); code != http.StatusOK ||
		!strings.Contains(owner.last, "It may wake 2 computers; 1 of them have no cable adapter") ||
		!strings.Contains(owner.last, `name="targets" value="desks" checked`) {
		t.Fatalf("put in: %d %.8000s", code, owner.last)
	}
	owner.get(c + "/state")
	if !strings.Contains(owner.last, "<td><code>00:16:3e:00:00:42</code></td>") || strings.Contains(owner.last, "Take the MAC addresses") {
		t.Fatalf("the state's page: %.8000s", owner.last)
	}
	// The desk docked elsewhere: told, then taken by the button
	inventory("00:16:3e:00:00:44")
	owner.get(c + "/state")
	if !strings.Contains(owner.last, "1 computers&#39; MAC addresses in the next state differ") {
		t.Fatalf("behind: %.8000s", owner.last)
	}
	if code, _ := owner.post(c+"/state/macs", url.Values{"seen": {seen()}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "<td><code>00:16:3e:00:00:44</code></td>") || strings.Contains(owner.last, "Take the MAC addresses") {
		t.Fatalf("taken: %d %.8000s", code, owner.last)
	}
	// An old agent enrolled since: the state's page says the state needs v1.4's
	exec(`UPDATE computers SET state_level = 1 WHERE id = $1`, laptop)
	owner.get(c + "/state")
	if !strings.Contains(owner.last, "1 of 2 computers have an agent that doesn&#39;t take networks") {
		t.Fatalf("an old agent: %.8000s", owner.last)
	}
	exec(`UPDATE computers SET state_level = $1 WHERE id = $2`, verify.NetworksLevel, laptop)
	// Removed: none left
	owner.get(c + "/state/actions")
	if code, _ := owner.post(c+"/state/action/remove", url.Values{"seen": {seen()}, "name": {verify.WakeAction}}); code != http.StatusOK {
		t.Fatalf("removed: %d", code)
	}
	owner.get(c + "/state")
	if strings.Contains(owner.last, "00:16:3e:00:00:44") {
		t.Fatalf("a MAC address without the action: %.8000s", owner.last)
	}
	// A person: neither
	for _, p := range []string{"/state/wake", "/state/macs"} {
		if code, _ := person.post(c+p, url.Values{"groups": {"office"}, "targets": {"desks"}, "per_hour": {"1"}}); code != http.StatusForbidden {
			t.Errorf("a person posts %s: %d", p, code)
		}
	}
}
