package statements

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// groupComputers are two computers of the company, enrolled: x and y.
func groupComputers(t *testing.T, e *env) (string, string) {
	t.Helper()
	ctx := context.Background()
	pc := func(n string) string { x := sha256.Sum256([]byte(n)); return hex.EncodeToString(x[:]) }
	x, y := pc("x"), pc("y")
	db := storetest.Superuser(t, e.s)
	defer db.Close(ctx)
	for name, id := range map[string]string{"PC-X": x, "PC-Y": y} {
		if _, err := db.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', $3)`,
			id, e.company, name); err != nil {
			t.Fatal(err)
		}
	}
	return x, y
}

// keepGroups signs and keeps a state listing the computers ids that groups has, in their groups, signed from draft.
func (e *env) keepGroups(draft string, serial int64, ids []string, groups map[string][]string) {
	e.t.Helper()
	pcs := []verify.Computer{}
	for _, id := range ids {
		if gs, ok := groups[id]; ok {
			pcs = append(pcs, verify.Computer{ID: id, Name: "PC-" + id[:4], Groups: gs})
		}
	}
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: time.Now().UTC().Truncate(time.Second),
		Company: e.chain.CompanyID(), Admins: 1, Serial: serial, Server: server, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: pcs, Files: map[string]string{},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	signed, err := e.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := SubmitState(context.Background(), e.s, server, e.admin, e.company, signed, draft, nil); err != nil {
		e.t.Fatal(err)
	}
}

// The group edits a state kept does are those still waiting in the next state: one made after the draft was sent
// stays waiting; one another draft kept before did isn't done again.
func TestGroupEditsAfterSent(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	def := Defaults{Release: strings.Repeat("ab", 32), Version: "v1.0.0"}
	x, y := groupComputers(t, e)
	e.keepGroups("", 1, []string{x, y}, map[string][]string{x: {"A"}, y: {"Other"}})
	if err := SetMemberRights(ctx, e.s, e.admin, e.company, e.person, MemberRights{Rights: []string{RightData},
		Groups: []string{"A", "Other"}}); err != nil {
		t.Fatal(err)
	}
	groups := func() []string {
		t.Helper()
		all, err := MemberRightsOf(ctx, e.s, e.admin, e.company)
		if err != nil {
			t.Fatal(err)
		}
		return all[e.person].Groups
	}
	waiting := func() []GroupEdit {
		t.Helper()
		var raw []byte
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT group_edits FROM next_states WHERE company_id = $1`, e.company).Scan(&raw)
		}); err != nil {
			t.Fatal(err)
		}
		var es []GroupEdit
		if err := json.Unmarshal(raw, &es); err != nil {
			t.Fatal(err)
		}
		return es
	}
	n, err := NextState(ctx, e.s, e.admin, e.company, def)
	if err == nil {
		n, err = RenameNextGroup(ctx, e.s, e.admin, e.company, n.Seen, def, "A", "B")
	}
	if err != nil {
		t.Fatal(err)
	}
	first, err := SendNext(ctx, e.s, e.admin, e.company, n.Seen, def)
	if err != nil {
		t.Fatal(err)
	}
	if n, err = RenameNextGroup(ctx, e.s, e.admin, e.company, n.Seen, def, "Other", "C"); err != nil {
		t.Fatal(err)
	}
	second, err := SendNext(ctx, e.s, e.admin, e.company, n.Seen, def)
	if err != nil {
		t.Fatal(err)
	}
	if n, err = RenameNextGroup(ctx, e.s, e.admin, e.company, n.Seen, def, "C", "D"); err != nil {
		t.Fatal(err)
	}
	// The second draft kept: its two renames done, the third waiting
	e.keepGroups(second, 2, []string{x, y}, map[string][]string{x: {"B"}, y: {"C"}})
	if es := waiting(); len(es) != 1 || es[0].From != "C" || es[0].To != "D" || es[0].ID == "" {
		t.Fatalf("waiting after the second draft: %+v", es)
	}
	if gs := groups(); !slices.Equal(gs, []string{"B", "C"}) {
		t.Fatalf("after the second draft: %v", gs)
	}
	// A new group A given ahead; the first draft, kept after: its rename done already, not again
	if err := SetMemberRights(ctx, e.s, e.admin, e.company, e.person, MemberRights{Rights: []string{RightData},
		Groups: []string{"B", "C", "A"}}); err != nil {
		t.Fatal(err)
	}
	e.keepGroups(first, 3, []string{x, y}, map[string][]string{x: {"B"}, y: {"Other"}})
	if gs := groups(); !slices.Equal(gs, []string{"B", "C", "A"}) {
		t.Fatalf("after the first draft, kept late: %v", gs)
	}
	if es := waiting(); len(es) != 1 || es[0].To != "D" {
		t.Fatalf("waiting after the first draft: %+v", es)
	}
	// Past MaxGroupEdits waiting: refused, nothing of it kept
	for k := 0; len(waiting()) < MaxGroupEdits; k++ {
		from, to := "D", "E" // (the next state has D since the third rename)
		if k%2 == 1 {
			from, to = "E", "D"
		}
		if n, err = NextState(ctx, e.s, e.admin, e.company, def); err == nil {
			_, err = RenameNextGroup(ctx, e.s, e.admin, e.company, n.Seen, def, from, to)
		}
		if err != nil {
			t.Fatalf("rename %d: %v", k+1, err)
		}
	}
	n, err = NextState(ctx, e.s, e.admin, e.company, def)
	if err == nil {
		_, err = RemoveNextGroup(ctx, e.s, e.admin, e.company, n.Seen, def, "B")
	}
	if !errors.Is(err, ErrTooManyGroupEdits) || len(waiting()) != MaxGroupEdits {
		t.Fatalf("past MaxGroupEdits: %v, %d waiting", err, len(waiting()))
	}
	if after, _ := NextState(ctx, e.s, e.admin, e.company, def); after.Seen != n.Seen {
		t.Fatal("a removal refused changed the next state")
	}
}

// The edits done one after another, names regardless of case: a name used again after its group was renamed or
// removed gets none of that group's rights (each of a review's cases, 2026-12-29), a rename onto a name given ahead
// merges them, groups swapped swap them.
func TestFollowNames(t *testing.T) {
	rn := func(from, to string) GroupEdit { return GroupEdit{From: from, To: to} }
	for _, c := range []struct {
		name  string
		gs    []string
		edits []GroupEdit
		want  []string
		took  []int
	}{
		{"renamed", []string{"a", "X"}, []GroupEdit{rn("A", "B")}, []string{"B", "X"}, []int{0}},
		{"a new A, not renamed", []string{"A"}, []GroupEdit{rn("A", "B")}, []string{"B"}, []int{0}},
		{"a new A renamed", []string{"A"}, []GroupEdit{rn("A", "B"), rn("A", "C")}, []string{"B"}, []int{0}},
		{"its new name removed, made again and renamed", []string{"A"},
			[]GroupEdit{rn("A", "B"), rn("B", ""), rn("B", "C")}, []string{}, []int{0, 1}},
		{"renamed twice", []string{"A"}, []GroupEdit{rn("A", "B"), rn("B", "C")}, []string{"C"}, []int{0, 1}},
		{"onto a name given ahead", []string{"A", "B"}, []GroupEdit{rn("A", "B")}, []string{"B"}, []int{0}},
		{"swapped, A's", []string{"A"}, []GroupEdit{rn("A", "T"), rn("B", "A"), rn("T", "B")}, []string{"B"}, []int{0, 2}},
		{"swapped, B's", []string{"B"}, []GroupEdit{rn("A", "T"), rn("B", "A"), rn("T", "B")}, []string{"A"}, []int{1}},
		{"removed", []string{"A", "X"}, []GroupEdit{rn("a", "")}, []string{"X"}, []int{0}},
		{"not named", []string{"X"}, []GroupEdit{rn("A", "B")}, []string{"X"}, nil},
	} {
		if got, took := followNames(c.gs, c.edits); !slices.Equal(got, c.want) || !slices.Equal(took, c.took) {
			t.Errorf("%s: %v %v, want %v %v", c.name, got, took, c.want, c.took)
		}
	}
}

// The rights given by a group's name follow the group (decided 2026-12-29): a rename made in the next state takes
// them to the new name once the state signed from it is kept, a removal made there takes them away; a name only gone
// from a state keeps them, as a group given ahead does until it is there; a name used again after its group was
// removed gets none. The people's units, the API tokens' and the SSO rules' (the company's connection's, the owner's
// for the company only), each change in the audit log.
func TestRightsFollowGroups(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	def := Defaults{Release: strings.Repeat("ab", 32), Version: "v1.0.0"}
	x, y := groupComputers(t, e)
	db := storetest.Superuser(t, e.s)
	defer db.Close(ctx)
	serial := int64(0)
	keep := func(draft string, groups map[string][]string) {
		t.Helper()
		serial++
		e.keepGroups(draft, serial, []string{x, y}, groups)
	}
	keep("", map[string][]string{x: {"A"}, y: {"Other"}})

	// A person's data for A and for Planned (no group yet), a token's units A, the company's SSO rule's A and Planned,
	// the owner's rules A for this company and for another
	if err := SetMemberRights(ctx, e.s, e.admin, e.company, e.person, MemberRights{Rights: []string{RightData},
		Groups: []string{"a", "Planned"}}); err != nil {
		t.Fatal(err)
	}
	var token, conn, owner string
	if err := db.QueryRow(ctx, `INSERT INTO api_tokens (company_id, name, hash, rights, all_units, groups, expires, created_at)
	                            VALUES ($1, 'sync', $2, '{data}', false, '{A}', now() + interval '1 day', now()) RETURNING id`,
		e.company, make([]byte, 32)).Scan(&token); err != nil {
		t.Fatal(err)
	}
	connection := func(company any, mapping string) string {
		t.Helper()
		var id string
		if err := db.QueryRow(ctx, `INSERT INTO sso_connections (company_id, name, issuer, client_id, client_secret, groups_claim, mapping, set_at)
		                            VALUES ($1, 'IdP', 'https://idp.example.com', 'client', 'secret', 'groups', $2, now()) RETURNING id`,
			company, mapping).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	conn = connection(e.company, `[{"group":"staff","role":"person","units":["A","Planned"],"rights":["data"]},{"group":"it","role":"admin"}]`)
	owner = connection(nil, `[{"group":"o","company":"`+e.company+`","role":"person","units":["A"],"rights":["data"]},`+
		`{"group":"o","company":"`+e.other+`","role":"person","units":["A"],"rights":["data"]}]`)
	units := func(id string) [][]string {
		t.Helper()
		var raw []byte
		if err := db.QueryRow(ctx, `SELECT mapping FROM sso_connections WHERE id = $1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var rules []struct {
			Units []string `json:"units"`
		}
		if err := json.Unmarshal(raw, &rules); err != nil {
			t.Fatal(err)
		}
		var out [][]string
		for _, r := range rules {
			out = append(out, r.Units)
		}
		return out
	}
	check := func(when string, groups, tokenGroups []string, connUnits, ownerUnits [][]string) {
		t.Helper()
		all, err := MemberRightsOf(ctx, e.s, e.admin, e.company)
		if err != nil || !slices.Equal(all[e.person].Groups, groups) {
			t.Errorf("%s: the person's groups %v (%v), want %v", when, all[e.person].Groups, err, groups)
		}
		var tg []string
		if err := db.QueryRow(ctx, `SELECT groups FROM api_tokens WHERE id = $1`, token).Scan(&tg); err != nil || !slices.Equal(tg, tokenGroups) {
			t.Errorf("%s: the token's groups %v (%v), want %v", when, tg, err, tokenGroups)
		}
		if got := units(conn); !slices.EqualFunc(got, connUnits, slices.Equal) {
			t.Errorf("%s: the company's rules' units %v, want %v", when, got, connUnits)
		}
		if got := units(owner); !slices.EqualFunc(got, ownerUnits, slices.Equal) {
			t.Errorf("%s: the owner's rules' units %v, want %v", when, got, ownerUnits)
		}
	}
	entry := func(action string) map[string]any {
		t.Helper()
		recs, _, err := audit.Read(ctx, e.s, store.System, audit.CompanyChain(e.company))
		if err != nil {
			t.Fatal(err)
		}
		r := recs[len(recs)-1]
		if r.Entry.Action != action {
			t.Fatalf("the newest entry %s, want %s", r.Entry.Action, action)
		}
		return r.Entry.Details
	}
	may := func(id string) bool {
		t.Helper()
		sc, err := ScopeOf(ctx, e.s, e.person, e.company)
		if err != nil {
			t.Fatal(err)
		}
		return sc.May(RightData, id)
	}
	if !may(x) || may(y) {
		t.Fatal("the person's data for A")
	}

	// A renamed B in the next state, sent and signed: the rights go with it
	n, err := NextState(ctx, e.s, e.admin, e.company, def)
	if err != nil {
		t.Fatal(err)
	}
	if n, err = RenameNextGroup(ctx, e.s, e.admin, e.company, n.Seen, def, "A", "B"); err != nil {
		t.Fatal(err)
	}
	draft, err := SendNext(ctx, e.s, e.admin, e.company, n.Seen, def)
	if err != nil {
		t.Fatal(err)
	}
	keep(draft, map[string][]string{x: {"B"}, y: {"Other"}})
	check("renamed", []string{"B", "Planned"}, []string{"B"}, [][]string{{"B", "Planned"}, nil}, [][]string{{"B"}, {"A"}})
	if d := entry("rights.group_renamed"); d["group"] != "A" || d["to"] != "B" || len(d["members"].([]any)) != 1 ||
		len(d["tokens"].([]any)) != 1 || len(d["sso_connections"].([]any)) != 2 {
		t.Fatalf("the rename's entry: %v", d)
	}
	if !may(x) || may(y) {
		t.Fatal("the person's data for B")
	}

	// B gone from a state, not removed (its computer in another group): its rights stay, as a group's given ahead
	keep("", map[string][]string{x: {"Other"}, y: {"Other"}})
	check("gone", []string{"B", "Planned"}, []string{"B"}, [][]string{{"B", "Planned"}, nil}, [][]string{{"B"}, {"A"}})
	if entry("state.signed")["serial"] != float64(serial) {
		t.Fatal("an entry of rights for a state that changed none")
	}
	if may(x) {
		t.Fatal("the person's data for B, with no computer in it")
	}
	// B there again: its rights count
	keep("", map[string][]string{x: {"B"}, y: {"Other"}})
	if !may(x) || may(y) {
		t.Fatal("the person's data for B there again")
	}

	// B removed in the next state, sent and signed: B's rights go, Planned's stay
	if n, err = NextState(ctx, e.s, e.admin, e.company, def); err != nil {
		t.Fatal(err)
	}
	if n, err = RemoveNextGroup(ctx, e.s, e.admin, e.company, n.Seen, def, "b"); err != nil {
		t.Fatal(err)
	}
	if draft, err = SendNext(ctx, e.s, e.admin, e.company, n.Seen, def); err != nil {
		t.Fatal(err)
	}
	keep(draft, map[string][]string{x: {"Other"}, y: {"Other"}})
	// (the owner's rule for this company, left with no units, gone: a person's rule needs one, and gave B only)
	check("removed", []string{"Planned"}, []string{}, [][]string{{"Planned"}, nil}, [][]string{{"A"}})
	d := entry("rights.group_removed")
	if d["group"] != "b" || d["to"] != nil || len(d["members"].([]any)) != 1 ||
		len(d["tokens"].([]any)) != 1 || len(d["sso_connections"].([]any)) != 2 {
		t.Fatalf("the removal's entry: %v", d)
	}
	if dropped, _ := d["sso_rules_dropped"].([]any); len(dropped) != 1 ||
		dropped[0].(map[string]any)["connection"] != owner || dropped[0].(map[string]any)["group"] != "o" {
		t.Fatalf("the removal's entry, the rules dropped: %v", d["sso_rules_dropped"])
	}
	var ruleUnits []byte
	if err := db.QueryRow(ctx, `SELECT mapping FROM sso_connections WHERE id = $1`, owner).Scan(&ruleUnits); err != nil ||
		!strings.Contains(string(ruleUnits), e.other) || strings.Contains(string(ruleUnits), e.company) {
		t.Fatalf("the owner's rules: %s %v", ruleUnits, err)
	}

	// Planned made: the rights given ahead count; B made again: none of the old B's
	keep("", map[string][]string{x: {"Planned"}, y: {"B", "Other"}})
	check("planned and B again", []string{"Planned"}, []string{}, [][]string{{"Planned"}, nil}, [][]string{{"A"}})
	if !may(x) || may(y) {
		t.Fatal("the person's data: Planned's, not the new B's")
	}
	if entry("state.signed")["serial"] != float64(serial) {
		t.Fatal("an entry of rights for a state that changed none")
	}
}

// Each right over its own groups (an SSO sign-in's right_groups, decided 2026-12-31): "statistics" over A only,
// "data" over A and Other; a rename follows each right's groups too; the panel's form gives every right its units.
func TestRightGroups(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	def := Defaults{Release: strings.Repeat("ab", 32), Version: "v1.0.0"}
	x, y := groupComputers(t, e)
	db := storetest.Superuser(t, e.s)
	defer db.Close(ctx)
	e.keepGroups("", 1, []string{x, y}, map[string][]string{x: {"A"}, y: {"Other"}})
	if err := SetMemberRights(ctx, e.s, e.admin, e.company, e.person, MemberRights{Rights: []string{RightData}, Groups: []string{"A"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE member_rights SET groups = '{A,Other}', rights = '{data,statistics}',
	                           right_groups = '{"data": ["A", "Other"], "statistics": ["A"]}' WHERE account_id = $1 AND company_id = $2`, e.person, e.company); err != nil {
		t.Fatal(err)
	}
	may := func(right, id string) bool {
		t.Helper()
		sc, err := ScopeOf(ctx, e.s, e.person, e.company)
		if err != nil {
			t.Fatal(err)
		}
		return sc.May(right, id)
	}
	if !may(RightData, x) || !may(RightData, y) || !may(RightStatistics, x) || may(RightStatistics, y) {
		t.Fatal("each right over its own groups")
	}
	n, err := NextState(ctx, e.s, e.admin, e.company, def)
	if err != nil {
		t.Fatal(err)
	}
	if n, err = RenameNextGroup(ctx, e.s, e.admin, e.company, n.Seen, def, "A", "B"); err != nil {
		t.Fatal(err)
	}
	draft, err := SendNext(ctx, e.s, e.admin, e.company, n.Seen, def)
	if err != nil {
		t.Fatal(err)
	}
	e.keepGroups(draft, 2, []string{x, y}, map[string][]string{x: {"B"}, y: {"Other"}})
	var groups []string
	var rights map[string][]string
	if err := db.QueryRow(ctx, `SELECT groups, right_groups FROM member_rights WHERE account_id = $1 AND company_id = $2`, e.person, e.company).Scan(&groups, &rights); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(groups, []string{"B", "Other"}) || !slices.Equal(rights["statistics"], []string{"B"}) || !slices.Equal(rights["data"], []string{"B", "Other"}) {
		t.Fatalf("renamed: %v %v", groups, rights)
	}
	if !may(RightStatistics, x) || may(RightStatistics, y) {
		t.Fatal("statistics over B")
	}
	// The panel's form: every right over its units again
	if err := SetMemberRights(ctx, e.s, e.admin, e.company, e.person, MemberRights{Rights: []string{RightData, RightStatistics}, Groups: []string{"B", "Other"}}); err != nil {
		t.Fatal(err)
	}
	if !may(RightStatistics, y) {
		t.Fatal("the form's units for every right")
	}
}
