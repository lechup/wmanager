package statements

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// The wake action and the MAC addresses in the next state (v1.4, part 17b): the action put in with the groups that
// send it and those it may wake (the draft's); each edit gives the computers it may wake their cable adapter's MAC
// address from their newest inventories (one with a default gateway first; a computer whose inventory has no cable
// adapter keeps its own), the others none, none without the action; the next state tells how many differ; a group
// renamed or removed is so in its targets too (none left: the action goes).
func TestWakeEdits(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	def := Defaults{Release: strings.Repeat("ab", 32), Version: "v1.0.0"}
	desk, laptop, front := strings.Repeat("d", 64), strings.Repeat("e", 64), strings.Repeat("f", 64)
	list := strings.Repeat("c", 64) // (a group's package list)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range []string{desk, laptop, front} {
		exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $2, $3, $4, 5)`, c, e.company,
			[]byte{byte(i)}, []string{"DESK-07", "LAPTOP-02", "FRONT-01"}[i])
	}
	inventory := func(computer, now string) {
		t.Helper()
		exec(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		      VALUES ($1, $2, now(), now(), '{}', $3, '{}')
		      ON CONFLICT (computer_id) DO UPDATE SET now = excluded.now`, computer, e.company, now)
	}
	// The desk: a dock's cable adapter in use (a gateway) and its own not; the laptop: a cable one; the front desk's
	// computer, not one it may wake: a cable one
	inventory(desk, `{"adapters": {"00:16:3e:00:00:01": {"kind": "cable", "ipv4": []},
	                               "00:16:3e:00:00:42": {"kind": "cable", "ipv4": ["192.168.10.7/24"], "gateway": "192.168.10.1"},
	                               "00:16:3e:00:00:43": {"kind": "wifi", "ipv4": []}}}`)
	inventory(laptop, `{"adapters": {"00:16:3e:00:00:52": {"kind": "cable", "ipv4": []}}}`)
	inventory(front, `{"adapters": {"00:16:3e:00:00:62": {"kind": "cable", "ipv4": []}}}`)

	n, err := NextState(ctx, e.s, e.admin, e.company, def)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(f func(*verify.StateDraft) error) Next {
		t.Helper()
		var err error
		if n, err = EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, f); err != nil {
			t.Fatal(err)
		}
		return n
	}
	macs := func() map[string]string {
		out := map[string]string{}
		for _, c := range n.Draft.Computers {
			if c.MAC != "" {
				out[c.Name] = c.MAC
			}
		}
		return out
	}
	behind := func() int {
		t.Helper()
		b, err := MACsBehind(ctx, e.s, e.admin, e.company, n.Draft)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	edit(func(d *verify.StateDraft) error {
		for _, g := range []string{"office", "desks", "front"} {
			if err := AddGroup(d, g, list); err != nil {
				return err
			}
		}
		for c, g := range map[string]string{desk: "desks", laptop: "desks", front: "front"} {
			if err := SetComputer(d, c, map[string]string{desk: "DESK-07", laptop: "LAPTOP-02", front: "FRONT-01"}[c], true, []string{g}); err != nil {
				return err
			}
		}
		return nil
	})
	if len(macs()) != 0 || behind() != 0 {
		t.Fatalf("without the action: %v %d", macs(), behind())
	}
	// A group the draft hasn't: refused
	if _, err := EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error {
		return SetWake(d, []string{"office"}, []string{"nowhere"}, 10)
	}); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("a target group the draft hasn't: %v", err)
	}
	edit(func(d *verify.StateDraft) error { return SetWake(d, []string{"office"}, []string{"desks"}, 10) })
	want := map[string]string{"DESK-07": "00:16:3e:00:00:42", "LAPTOP-02": "00:16:3e:00:00:52"}
	if got := macs(); !maps.Equal(got, want) || behind() != 0 {
		t.Fatalf("put in: %v %d", got, behind())
	}
	if i := slices.IndexFunc(n.Draft.Actions, func(a verify.Action) bool { return a.Name == verify.WakeAction }); i < 0 ||
		n.Draft.Actions[i].Script != "" || n.Draft.Actions[i].Limit != WakeLimit || n.Draft.Actions[i].Params[0].Kind != verify.ParamComputer {
		t.Fatalf("the action: %+v", n.Draft.Actions)
	}
	if all, without := WakeTargets(n.Draft); all != 2 || len(without) != 0 {
		t.Fatalf("targets: %d %v", all, without)
	}

	// The laptop on Wi-Fi now: it keeps its own; the desk docked elsewhere: told, then taken by the next edit
	inventory(laptop, `{"adapters": {"00:16:3e:00:00:53": {"kind": "wifi", "ipv4": []}}}`)
	inventory(desk, `{"adapters": {"00:16:3e:00:00:44": {"kind": "cable", "ipv4": []}}}`)
	if n, err = NextState(ctx, e.s, e.admin, e.company, def); err != nil || behind() != 1 {
		t.Fatalf("behind: %d %v", behind(), err)
	}
	edit(func(*verify.StateDraft) error { return nil })
	want["DESK-07"] = "00:16:3e:00:00:44"
	if got := macs(); !maps.Equal(got, want) || behind() != 0 {
		t.Fatalf("taken: %v %d", got, behind())
	}

	// The front desk's group a target too: its own; renamed, still; the desks' group removed: theirs go
	edit(func(d *verify.StateDraft) error {
		return SetWake(d, []string{"office"}, []string{"desks", "front"}, 10)
	})
	want["FRONT-01"] = "00:16:3e:00:00:62"
	if got := macs(); !maps.Equal(got, want) {
		t.Fatalf("two targets: %v", got)
	}
	edit(func(d *verify.StateDraft) error { return RenameGroup(d, "front", "Reception") })
	if i := slices.IndexFunc(n.Draft.Actions, func(a verify.Action) bool { return a.Name == verify.WakeAction }); i < 0 ||
		!slices.Equal(n.Draft.Actions[i].Targets, []string{"desks", "Reception"}) || macs()["FRONT-01"] == "" {
		t.Fatalf("renamed: %+v %v", n.Draft.Actions, macs())
	}
	edit(func(d *verify.StateDraft) error { return RemoveGroup(d, "desks") })
	if got := macs(); !maps.Equal(got, map[string]string{"FRONT-01": "00:16:3e:00:00:62"}) {
		t.Fatalf("a target group removed: %v", got)
	}
	// Its last target group removed: the action goes, and every MAC address with it
	edit(func(d *verify.StateDraft) error { return RemoveGroup(d, "Reception") })
	if len(macs()) != 0 || slices.ContainsFunc(n.Draft.Actions, func(a verify.Action) bool { return a.Name == verify.WakeAction }) {
		t.Fatalf("no target left: %v %+v", macs(), n.Draft.Actions)
	}
	// Put in again, then removed: none
	edit(func(d *verify.StateDraft) error {
		if err := AddGroup(d, "desks", list); err != nil {
			return err
		}
		if err := SetComputer(d, desk, "DESK-07", true, []string{"desks"}); err != nil {
			return err
		}
		return SetWake(d, []string{"office"}, []string{"desks"}, 10)
	})
	if got := macs(); !maps.Equal(got, map[string]string{"DESK-07": "00:16:3e:00:00:44"}) {
		t.Fatalf("again: %v", got)
	}
	edit(func(d *verify.StateDraft) error { return RemoveAction(d, verify.WakeAction) })
	if _, script := n.Draft.Files[""]; len(macs()) != 0 || script {
		t.Fatalf("removed: %v %v", macs(), n.Draft.Files)
	}
}

// Starting the wake action (v1.4, part 17): its computer to wake one the action may wake (of its targets, listed,
// not a sender) and the starter's: a person with "actions" over the sender only can't wake a computer outside their
// units (requirement 24).
func TestWakeStart(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	pc := func(n string) string { x := strings.Repeat(n, 64); return x[:64] }
	office, desk, front, unlisted := pc("a"), pc("b"), pc("c"), pc("d")
	db := storetest.Superuser(t, e.s)
	for name, id := range map[string]string{"OFFICE-01": office, "DESK-07": desk, "FRONT-01": front, "NEW-01": unlisted} {
		if _, err := db.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $2, $3, $4, $5)`,
			id, e.company, []byte(name), name, verify.NetworksLevel); err != nil {
			t.Fatal(err)
		}
	}
	wake := verify.Action{Name: verify.WakeAction, Groups: []string{"office"}, Targets: []string{"desks"}, RunAs: "system",
		Params: []verify.ActionParam{{Name: verify.ParamComputer, Kind: verify.ParamComputer}}, PerHour: 10, Limit: WakeLimit}
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: time.Now().UTC().Truncate(time.Second),
		Company: e.chain.CompanyID(), Admins: 1, Serial: 1, Server: server, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: office, Name: "OFFICE-01", Groups: []string{"office"}},
			{ID: desk, Name: "DESK-07", Groups: []string{"desks"}, MAC: "00:16:3e:00:00:42"},
			{ID: front, Name: "FRONT-01", Groups: []string{"front"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{},
		Actions: []verify.Action{wake}})
	st, err := e.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, st, "", nil); err != nil {
		t.Fatal(err)
	}
	start := func(who, target string) error {
		_, err := StartAction(ctx, e.s, who, e.company, verify.WakeAction, []string{office}, map[string]string{verify.ParamComputer: target}, time.Now())
		return err
	}
	if err := start(e.admin, desk); err != nil {
		t.Fatalf("an administrator wakes the desk: %v", err)
	}
	for name, target := range map[string]string{"the sender": office, "not of its targets": front, "not listed": unlisted} {
		if err := start(e.admin, target); !errors.Is(err, ErrNotWakeTarget) || !errors.Is(err, ErrNotForThem) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A person with "actions" over the office: not the desk, outside their units; with it, yes
	if err := SetMemberRights(ctx, e.s, e.admin, e.company, e.person, MemberRights{Rights: []string{RightData, RightActions},
		Groups: []string{"office"}}); err != nil {
		t.Fatal(err)
	}
	if err := start(e.person, desk); !errors.Is(err, ErrNotWakeTarget) {
		t.Fatalf("a person wakes a computer outside their units: %v", err)
	}
	if err := SetMemberRights(ctx, e.s, e.admin, e.company, e.person, MemberRights{Rights: []string{RightData, RightActions},
		Groups: []string{"office"}, Computers: []string{desk}}); err != nil {
		t.Fatal(err)
	}
	if err := start(e.person, desk); err != nil {
		t.Fatalf("a person wakes a computer of their units: %v", err)
	}
}

// The MAC addresses' rules without the database: a target through the default groups (default_new not counting, it
// is for computers not listed); a computer no longer one it may wake loses its own, the targets keep theirs, none
// taken without inventories (as NextDraft, after a 31b edit); the sender's group removed, the action goes.
func TestWakeMACRules(t *testing.T) {
	wake := verify.Action{Name: verify.WakeAction, Groups: []string{"office"}, Targets: []string{"All"}, RunAs: "system",
		Params: []verify.ActionParam{{Name: verify.ParamComputer, Kind: verify.ParamComputer}}, PerHour: 1, Limit: WakeLimit}
	d := verify.StateDraft{Default: []string{"all"}, DefaultNew: []string{"desks"}, Actions: []verify.Action{wake},
		Computers: []verify.Computer{{ID: "a", Name: "A", Groups: []string{"office"}, MAC: "00:16:3e:00:00:01"},
			{ID: "b", Name: "B", Groups: []string{}}}, Files: map[string]string{"groups/office/choco-reqs.txt": strings.Repeat("c", 64)}}
	fillMACs(&d, map[string]string{"b": "00:16:3e:00:00:02", "x": "00:16:3e:00:00:09"})
	if d.Computers[0].MAC != "00:16:3e:00:00:01" || d.Computers[1].MAC != "00:16:3e:00:00:02" {
		t.Fatalf("through the default groups: %+v", d.Computers)
	}
	d.Default, d.Actions[0].Targets = nil, []string{"desks"} // (default_new's group: for computers not listed)
	if all, without := WakeTargets(d); all != 0 || len(without) != 0 {
		t.Fatalf("default_new counted: %d %v", all, without)
	}
	d.Actions[0].Targets = []string{"OFFICE"}
	fillMACs(&d, nil)
	if d.Computers[0].MAC != "00:16:3e:00:00:01" || d.Computers[1].MAC != "" {
		t.Fatalf("kept and lost: %+v", d.Computers)
	}
	if all, without := WakeTargets(d); all != 1 || len(without) != 0 {
		t.Fatalf("targets: %d %v", all, without)
	}
	if err := RemoveGroup(&d, "office"); err != nil || len(d.Actions) != 0 {
		t.Fatalf("the senders' group removed: %v %+v", err, d.Actions)
	}
}

// An inventory an agent got wrong hides no cable adapter: adapters not an object, an adapter not one, a key that
// isn't a MAC address, all zero or a group's; dashes and capitals taken as the address.
func TestCableMACs(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	db := storetest.Superuser(t, e.s)
	for i, now := range []string{
		`{"adapters": [{"kind": "cable"}]}`,
		`{"adapters": {"00:16:3e:00:01:01": "cable"}}`,
		`{"adapters": {"00:00:00:00:00:00": {"kind": "cable", "gateway": "10.0.0.1"}, "01:00:5e:00:00:01": {"kind": "cable", "gateway": "10.0.0.1"},
		               "zz": {"kind": "cable", "gateway": "10.0.0.1"}, "00-16-3E-00-03-01": {"kind": "cable"}}}`,
		`{"adapters": "none"}`,
	} {
		id := strings.Repeat(string(rune('a'+i)), 64)
		if _, err := db.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, $3, $1)`,
			id, e.company, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, inventory, now, errors)
		                           VALUES ($1, $2, now(), now(), '{}', $3, '{}')`, id, e.company, now); err != nil {
			t.Fatal(err)
		}
	}
	var got map[string]string
	if err := e.s.Tx(ctx, store.Who{Account: e.admin}, func(tx pgx.Tx) error {
		var err error
		got, err = cableMACs(ctx, tx, e.company)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, map[string]string{strings.Repeat("c", 64): "00:16:3e:00:03:01"}) {
		t.Fatalf("taken: %v", got)
	}
}

// Waking a computer from its page (v1.4, part 17c): for a person with "actions" over it; refused without the action,
// for a computer it may not wake, one without a MAC address, one polling now, one a run waits for, one last in no
// signed network with waking on, and when nobody may send it there now; one sender in each such network it was last
// in, polling now, of the action's groups, listed, not lost, of level 5 and under its runs an hour (refused ones not
// counted): one that refused in the hour last, then a cable's, on mains, heard from last; one run, in the audit log;
// one computer in two networks sends once.
func TestStartWake(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	id := func(n string) string { return strings.Repeat(n, 64)[:64] }
	desk, bare, front, cable, wifi, lab, lost, old, other := id("1"), id("2"), id("3"), id("4"), id("5"), id("6"), id("7"), id("8"), id("9")
	battery, recent, unlisted, cable2 := id("a"), id("b"), id("c"), id("0")
	office, labNet, hall := "3fba6824-e7fc-4543-a054-3f16f66d0167", "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01", "5d1e4f00-1111-4222-8333-944455556666"
	db := storetest.Superuser(t, e.s)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	names := map[string]string{desk: "DESK-07", bare: "DESK-08", front: "FRONT-01", cable: "OFFICE-01", wifi: "OFFICE-02",
		lab: "LAB-01", lost: "OFFICE-03", old: "OFFICE-04", other: "OTHER-01", battery: "OFFICE-05", recent: "OFFICE-06",
		unlisted: "OFFICE-07", cable2: "OFFICE-08"}
	for c, name := range names {
		exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $2, $3, $4, $5)`,
			c, e.company, []byte(name), name, verify.NetworksLevel)
	}
	in := func(c string, last time.Time, mains bool, nets ...string) {
		t.Helper()
		var parts []string
		for _, n := range nets {
			id, kind, _ := strings.Cut(n, ":")
			parts = append(parts, `{"id": "`+id+`", "cable": `+map[string]string{"cable": "true", "wifi": "false"}[kind]+`}`)
		}
		exec(`UPDATE computers SET last_contact = $2, on_mains = $3, networks_now = $4::jsonb WHERE id = $1`, c, last, mains,
			"["+strings.Join(parts, ",")+"]")
	}
	start := func(who, target string) ([]WakeSender, error) {
		_, senders, err := StartWake(ctx, e.s, who, e.company, target, now)
		return senders, err
	}
	ended := func() { // the runs done: a computer that was asked may be again
		t.Helper()
		exec(`UPDATE action_runs SET status = 'done' WHERE company_id = $1 AND status = 'waiting'`, e.company)
	}
	audited := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"action.started"%'
		                            AND convert_from(entry, 'UTF8') LIKE '%"wake"%'`, e.company).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := start(e.admin, desk); !errors.Is(err, ErrNoStateAction) {
		t.Fatalf("no state: %v", err)
	}
	wake := verify.Action{Name: verify.WakeAction, Groups: []string{"office", "lab"}, Targets: []string{"desks"}, RunAs: "system",
		Params: []verify.ActionParam{{Name: verify.ParamComputer, Kind: verify.ParamComputer}}, PerHour: 1, Limit: WakeLimit}
	net := func(id, subnet string, wake bool) verify.Network {
		return verify.Network{ID: id, Name: "", Site: "HQ", Subnet: subnet, GatewayMAC: "00:16:3e:77:00:01", Wake: wake, SNMP: []string{}}
	}
	listed := []verify.Computer{{ID: desk, Name: "DESK-07", Groups: []string{"desks"}, MAC: "00:16:3e:00:00:42"},
		{ID: bare, Name: "DESK-08", Groups: []string{"desks"}}, {ID: front, Name: "FRONT-01", Groups: []string{"front"}},
		{ID: lab, Name: "LAB-01", Groups: []string{"lab"}}, {ID: other, Name: "OTHER-01", Groups: []string{"front"}}}
	for _, c := range []string{cable, wifi, lost, old, battery, recent, cable2} {
		listed = append(listed, verify.Computer{ID: c, Name: names[c], Groups: []string{"office"}})
	}
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: now.Add(-time.Minute),
		Company: e.chain.CompanyID(), Admins: 1, Serial: 1, Server: server, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: listed, DefaultNew: []string{"office"}, // (one not listed: of the senders' group)
		Networks: []verify.Network{net(office, "192.168.10.0/24", true), net(labNet, "192.168.20.0/24", true), net(hall, "192.168.30.0/24", false)},
		Files:    map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{},
		Actions: []verify.Action{wake}})
	st, err := e.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, st, "", nil); err != nil {
		t.Fatal(err)
	}
	// Polling in the office now: a cable's on mains, one heard from before it, another heard from since that refused
	// the action in the hour, a cable's on a battery heard from last, a Wi-Fi's on mains; one lost, one of level 4, one
	// not of the action's groups, one the state doesn't list (each a cable's on mains, heard from last); in the lab, one
	in(cable, now.Add(-2*time.Minute), true, office+":cable")
	in(cable2, now.Add(-150*time.Second), true, office+":cable")
	in(recent, now.Add(-90*time.Second), true, office+":cable")
	exec(`INSERT INTO action_runs (company_id, id, computer_id, action, params, requested_by, requested_at, expires, status)
	      VALUES ($1, 'f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0', $2, 'wake', '{"computer": "x"}', $3, $4, $5, 'refused')`, e.company, recent, e.admin, now.Add(-10*time.Minute), now.Add(time.Hour))
	in(battery, now, false, office+":cable")
	in(wifi, now.Add(-time.Minute), true, office+":wifi")
	for _, c := range []string{lost, old, other, unlisted} {
		in(c, now, true, office+":cable")
	}
	exec(`UPDATE computers SET lost = 'lock' WHERE id = $1`, lost)
	exec(`UPDATE computers SET state_level = 4 WHERE id = $1`, old)
	in(lab, now, false, labNet+":wifi")

	// Refused: a person without "actions" over it; not of its targets; without a MAC address; polling now; last in
	// no signed network with waking on; one the server no longer has
	if _, err := start(e.person, desk); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("a person: %v", err)
	}
	if _, err := start(e.admin, front); !errors.Is(err, ErrNotWakeTarget) {
		t.Fatalf("not of its targets: %v", err)
	}
	if _, err := start(e.admin, bare); !errors.Is(err, ErrNoWakeMAC) {
		t.Fatalf("without a MAC address: %v", err)
	}
	in(desk, now.Add(-time.Minute), true, office+":cable")
	if _, err := start(e.admin, desk); !errors.Is(err, ErrAwake) {
		t.Fatalf("polling: %v", err)
	}
	in(desk, now.Add(-time.Hour), true, hall+":cable")
	if _, err := start(e.admin, desk); !errors.Is(err, ErrNoWakeNetwork) {
		t.Fatalf("in the hall: %v", err)
	}
	// Last in the office and the lab (asleep): the office's cable on mains (not the one that refused), and the lab's
	in(desk, now.Add(-time.Hour), true, office+":cable", labNet+":wifi", hall+":wifi")
	senders, err := start(e.admin, desk)
	if err != nil || len(senders) != 2 || senders[0] != (WakeSender{cable, "OFFICE-01", office}) || senders[1] != (WakeSender{lab, "LAB-01", labNet}) {
		t.Fatalf("the senders: %+v %v", senders, err)
	}
	var runs int
	var params string
	if err := db.QueryRow(ctx, `SELECT count(*), min(params::text) FROM action_runs WHERE company_id = $1 AND action = 'wake' AND id <> 'f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0'`, e.company).
		Scan(&runs, &params); err != nil || runs != 2 || !strings.Contains(params, desk) {
		t.Fatalf("the runs: %d %s %v", runs, params, err)
	}
	if n := audited(); n != 1 {
		t.Fatalf("audited: %d", n)
	}
	// Its runs: another computer's and one older than an hour not
	exec(`INSERT INTO action_runs (company_id, id, computer_id, action, params, requested_by, requested_at, expires, status)
	      VALUES ($1, 'f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1', $2, 'wake', jsonb_build_object('computer', $3::text), $4, $5, $6, 'done'),
	             ($1, 'f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2', $2, 'wake', jsonb_build_object('computer', $7::text), $4, $8, $8, 'done')`,
		e.company, wifi, bare, e.admin, now.Add(-time.Minute), now.Add(time.Hour), desk, now.Add(-61*time.Minute))
	if rs, err := WakeRunsOf(ctx, e.s, e.admin, e.company, desk, now); err != nil || len(rs) != 2 || rs[0].Params[verify.ParamComputer] != desk {
		t.Fatalf("its runs: %+v %v", rs, err)
	}
	exec(`DELETE FROM action_runs WHERE id IN ('f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1', 'f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2')`)
	// Asked again while its runs wait: refused
	if _, err := start(e.admin, desk); !errors.Is(err, ErrWaking) {
		t.Fatalf("while waiting: %v", err)
	}
	// Again (1 run an hour): the office's other cable on mains; the lab's done its: the office's only; then the cable
	// on a battery, the Wi-Fi, the one that refused (a refusal doesn't count); then nobody
	for _, want := range []string{cable2, battery, wifi, recent} {
		ended()
		if senders, err := start(e.admin, desk); err != nil || len(senders) != 1 || senders[0].Computer != want {
			t.Fatalf("again, %s: %+v %v", names[want], senders, err)
		}
	}
	ended()
	if _, err := start(e.admin, desk); !errors.Is(err, ErrNoSender) {
		t.Fatalf("at last: %v", err)
	}
	// A person with "actions" over the desk only (the senders the server's): woken an hour later
	if err := SetMemberRights(ctx, e.s, e.admin, e.company, e.person, MemberRights{Rights: []string{RightData, RightActions},
		Computers: []string{desk}}); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Hour)
	in(cable, later, true, office+":cable")
	if _, senders, err := StartWake(ctx, e.s, e.person, e.company, desk, later); err != nil || len(senders) != 1 || senders[0].Computer != cable {
		t.Fatalf("the person's: %+v %v", senders, err)
	}
	// Two hours later, the lab's computer the only one polling, in both networks: one run
	ended()
	later = now.Add(2 * time.Hour)
	in(lab, later, false, office+":wifi", labNet+":wifi")
	if _, senders, err := StartWake(ctx, e.s, e.admin, e.company, desk, later); err != nil || len(senders) != 1 ||
		senders[0] != (WakeSender{lab, "LAB-01", office}) {
		t.Fatalf("in both: %+v %v", senders, err)
	}
	// The computer removed since the state was signed
	exec(`DELETE FROM action_runs WHERE computer_id = $1 OR params ->> 'computer' = $1`, desk)
	exec(`DELETE FROM computers WHERE id = $1`, desk)
	if _, err := start(e.admin, desk); !errors.Is(err, ErrNotWakeTarget) {
		t.Fatalf("removed: %v", err)
	}
}
