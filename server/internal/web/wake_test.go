package web

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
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

// Waking a computer from its page (v1.4, part 17c): the section for a person with "actions" over it whose newest
// state's wake action may wake it (one without a MAC address says it can't be); asked, the page shows its sender's run
// (a sender outside a person's units without its name and output) and waits for its first poll, reloading for
// MaxReloads at most; asked again meanwhile, it says it is being woken; nobody may send it, it says so; none sent it, it
// says so; then it says it polled; a refusal for a computer the action may not wake is said on its page; the actions'
// page names the computer woken; a person with "data" only has no section, and is refused.
func TestWakeComputer(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.panel.PublicURL = "https://wm.example.com"
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme, me := owner.idOf("Acme"), owner.idOf("owner@example.com")
	owner.post("/admin/member", url.Values{"company": {acme}, "account": {me}, "role": {"admin"}})
	person := e.person(owner, "person@example.com", acme, "person")
	personID := owner.idOf("person@example.com")
	desk, bare, sender := strings.Repeat("d1", 32), strings.Repeat("d2", 32), strings.Repeat("e2", 32)
	office := "3fba6824-e7fc-4543-a054-3f16f66d0167"
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.panel.Store.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level)
	      VALUES ($1, $4, '\x00', 'DESK-07', 5), ($2, $4, '\x01', 'OFFICE-01', 5), ($3, $4, '\x02', 'DESK-08', 5)`, desk, sender, bare, acme)
	now := e.clock.now()
	exec(`UPDATE computers SET last_contact = $2, on_mains = true, networks_now = jsonb_build_array(jsonb_build_object('id', $3::text, 'cable', true))
	      WHERE id = $1`, desk, now.Add(-time.Hour), office)
	exec(`UPDATE computers SET last_contact = $2, on_mains = true, networks_now = jsonb_build_array(jsonb_build_object('id', $3::text, 'cable', true))
	      WHERE id = $1`, sender, now, office)
	tok, account := owner.signIn()
	anna, _ := softkey.New(verify.ES256)
	e.registerKey(tok, account, anna)
	first := firstList(t, anna, now)
	e.api("POST", "companies/"+acme+"/chain", tok, first)
	h := first.Hash()
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: now.UTC().Truncate(time.Second),
		Company: hex.EncodeToString(h[:]), Admins: 1, Serial: 1, Server: "https://wm.example.com", Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: desk, Name: "DESK-07", Groups: []string{"desks"}, MAC: "00:16:3e:00:00:42"},
			{ID: bare, Name: "DESK-08", Groups: []string{"desks"}}, {ID: sender, Name: "OFFICE-01", Groups: []string{"office"}}},
		Networks: []verify.Network{{ID: office, Site: "HQ", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01", Wake: true, SNMP: []string{}}},
		Actions: []verify.Action{{Name: verify.WakeAction, Groups: []string{"office"}, Targets: []string{"desks"}, RunAs: "system",
			Params: []verify.ActionParam{{Name: verify.ParamComputer, Kind: verify.ParamComputer}}, PerHour: 2, Limit: statements.WakeLimit}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, _ := anna.SignStatement(raw, softkey.Options{})
	if _, err := statements.SubmitState(ctx, e.panel.Store, "https://wm.example.com", me, acme, st, "", nil); err != nil {
		t.Fatal(err)
	}
	page := "/c/" + acme + "/computer/" + desk

	owner.get(page)
	if !strings.Contains(owner.last, `<h2 id="wake">Wake-on-LAN</h2>`) || !strings.Contains(owner.last, "<button>Wake it</button>") ||
		strings.Contains(owner.last, `http-equiv="refresh"`) {
		t.Fatalf("the section: %.8000s", owner.last)
	}
	owner.get("/c/" + acme + "/computer/" + bare)
	if !strings.Contains(owner.last, "The signed state has no MAC address of its cable adapter") || strings.Contains(owner.last, "<button>Wake it</button>") {
		t.Fatalf("without a MAC address: %.8000s", owner.last)
	}
	// A person with "data" and "actions" over the desk only wakes it: the sender's run without its name
	if err := statements.SetMemberRights(ctx, e.panel.Store, me, acme, personID, statements.MemberRights{
		Rights: []string{statements.RightData, statements.RightActions}, Computers: []string{desk}}); err != nil {
		t.Fatal(err)
	}
	person.get(page)
	if code, _ := person.post(page+"/wake", nil); code != http.StatusOK || !strings.Contains(person.last, "Asked to wake at") ||
		!strings.Contains(person.last, "a computer of its network") || strings.Contains(person.last, "OFFICE-01") ||
		!strings.Contains(person.last, "It is being woken now") || strings.Contains(person.last, "<button>Wake it</button>") ||
		!strings.Contains(person.last, `http-equiv="refresh" content="10;url=`+page+`?r=1#wake"`) {
		t.Fatalf("a person asked: %d %.8000s", code, person.last)
	}
	// Its administrator sees the sender; asked again meanwhile: being woken
	if code, _ := owner.post(page+"/wake", nil); code != http.StatusOK || !strings.Contains(owner.last, "<td>OFFICE-01</td>") ||
		strings.Count(owner.last, "It is being woken now") != 1 {
		t.Fatalf("asked again: %d %.8000s", code, owner.last)
	}
	// Reloaded MaxReloads times: no more
	owner.get(page + "?r=" + strconv.Itoa(MaxReloads))
	if strings.Contains(owner.last, `http-equiv="refresh"`) || !strings.Contains(owner.last, "This page stopped reloading itself") {
		t.Fatalf("reloads stopped: %.8000s", owner.last)
	}
	// Its run done: asked again (2 an hour); that one failed: said, with the button; asked again: nobody may
	exec(`UPDATE action_runs SET status = 'done' WHERE company_id = $1`, acme)
	e.clock.add(time.Minute)
	if code, _ := owner.post(page+"/wake", nil); code != http.StatusOK || !strings.Contains(owner.last, "Asked to wake at") {
		t.Fatalf("a second time: %d %.8000s", code, owner.last)
	}
	exec(`UPDATE action_runs SET status = 'failed', reason = 'no packet went' WHERE company_id = $1 AND status = 'waiting'`, acme)
	owner.get(page)
	if !strings.Contains(owner.last, "No sender sent the magic packet") || !strings.Contains(owner.last, "no packet went") ||
		strings.Contains(owner.last, `http-equiv="refresh"`) || !strings.Contains(owner.last, "<button>Wake it</button>") {
		t.Fatalf("failed: %.8000s", owner.last)
	}
	if code, _ := owner.post(page+"/wake", nil); code != http.StatusOK || !strings.Contains(owner.last, "Nobody can wake it now") {
		t.Fatalf("a third time: %d %.8000s", code, owner.last)
	}
	// It polls: said, no button, no reload
	exec(`UPDATE computers SET last_contact = $2 WHERE id = $1`, desk, e.clock.now().Add(time.Second))
	owner.get(page)
	if !strings.Contains(owner.last, "It polled at") || !strings.Contains(owner.last, "It polls now: nothing to wake.") ||
		strings.Contains(owner.last, "<button>Wake it</button>") || strings.Contains(owner.last, `http-equiv="refresh"`) {
		t.Fatalf("polled: %.8000s", owner.last)
	}
	// A refusal for a computer the action may not wake (the sender): said on its page
	owner.get("/c/" + acme + "/computer/" + sender + "?wake=wake.notarget")
	if !strings.Contains(owner.last, "The signed state&#39;s wake action may not wake it.") || strings.Contains(owner.last, "<button>Wake it</button>") {
		t.Fatalf("not a target: %.8000s", owner.last)
	}
	owner.get("/c/" + acme + "/actions")
	if !strings.Contains(owner.last, "wake <code>computer=DESK-07</code>") {
		t.Fatalf("the actions' page: %.8000s", owner.last)
	}
	// A person with "data" over it only: no section, and refused
	if err := statements.SetMemberRights(ctx, e.panel.Store, me, acme, personID, statements.MemberRights{Rights: []string{statements.RightData},
		Computers: []string{desk}}); err != nil {
		t.Fatal(err)
	}
	person.get(page)
	if strings.Contains(person.last, "Wake-on-LAN") || !strings.Contains(person.last, "DESK-07") {
		t.Fatalf("a person's page: %.4000s", person.last)
	}
	if code, _ := person.post(page+"/wake", nil); code != http.StatusForbidden {
		t.Fatalf("a person wakes: %d", code)
	}
}
