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
