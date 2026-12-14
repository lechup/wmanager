package statements

import (
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

func TestNextState(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	def := Defaults{Release: strings.Repeat("ab", 32), Version: "v1.0.0"}
	setDefault := func(gs ...string) func(*verify.StateDraft) error {
		return func(d *verify.StateDraft) error { d.Default = gs; return nil }
	}

	// Never saved, no state: today's example settings and the server's agent
	n, err := NextState(ctx, e.s, e.admin, e.company, def)
	if err != nil || n.Revision != 0 || n.Base != (verify.Position{}) || n.Draft.Release != def.Release ||
		n.Draft.Version.Name != "v1.0.0" || n.Draft.Settings.UpdateTime != "12:00" || n.Draft.Computers == nil ||
		n.Draft.People == nil || len(n.Seen) != 64 {
		t.Fatalf("a first draft: %+v, %v", n, err)
	}
	for name, who := range map[string]string{"a person": e.person, "an outsider": e.outside} {
		if _, err := NextState(ctx, e.s, who, e.company, def); !errors.Is(err, ErrNotAdmin) && !errors.Is(err, ErrNotMember) {
			t.Errorf("%s reads the next state: %v", name, err)
		}
		if _, err := EditNext(ctx, e.s, who, e.company, n.Seen, def, setDefault("x")); !errors.Is(err, ErrNotAdmin) && !errors.Is(err, ErrNotMember) {
			t.Errorf("%s edits the next state: %v", name, err)
		}
		if _, err := SendNext(ctx, e.s, who, e.company, n.Seen, def); !errors.Is(err, ErrNotAdmin) && !errors.Is(err, ErrNotMember) {
			t.Errorf("%s sends the next state: %v", name, err)
		}
	}

	// Edited as seen; an edit of what was seen before refused, nothing lost
	first := n.Seen
	n, err = EditNext(ctx, e.s, e.admin, e.company, first, def, setDefault("all"))
	if err != nil || n.Revision != 1 || n.Seen == first || !slices.Equal(n.Draft.Default, []string{"all"}) {
		t.Fatalf("the first edit: %+v, %v", n, err)
	}
	if _, err := EditNext(ctx, e.s, e.admin, e.company, first, def, setDefault("else")); !errors.Is(err, ErrChanged) {
		t.Fatalf("an edit of what was seen before: %v", err)
	}
	n, err = EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error {
		d.DefaultNew = []string{"new"}
		return nil
	})
	if err != nil || n.Revision != 2 || !slices.Equal(n.Draft.Default, []string{"all"}) || n.UpdatedBy != "admin@example.com" {
		t.Fatalf("the second edit: %+v, %v", n, err)
	}
	if got, err := NextState(ctx, e.s, e.admin, e.company, def); err != nil || got.Seen != n.Seen {
		t.Fatalf("read back: %+v, %v", got, err)
	}

	// Checked as its state will be: a bad one isn't saved; an edit's own error is returned
	for name, edit := range map[string]func(*verify.StateDraft) error{
		"a device's name": func(d *verify.StateDraft) error {
			d.Files = map[string]string{"groups/office/CON.txt": strings.Repeat("ef", 32)}
			return nil
		},
		"a secret twice": func(d *verify.StateDraft) error { d.Secrets = []string{"Wifi", "Wifi"}; return nil },
	} {
		if _, err := EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, edit); !errors.Is(err, verify.ErrStatement) {
			t.Errorf("%s saved: %v", name, err)
		}
	}
	mine := errors.New("mine")
	if _, err := EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(*verify.StateDraft) error { return mine }); err != mine {
		t.Fatalf("the edit's error: %v", err)
	}

	// A saved draft names its release: another agent on the server changes nothing; what was seen before is refused
	if _, err := SendNext(ctx, e.s, e.admin, e.company, n.Seen, Defaults{Release: strings.Repeat("cd", 32), Version: "v1.0.0"}); err != nil {
		// the saved draft names its release already: the agent's doesn't change it
		t.Fatalf("sent with another agent: %v", err)
	}
	if _, err := SendNext(ctx, e.s, e.admin, e.company, first, def); !errors.Is(err, ErrChanged) {
		t.Fatalf("what was seen before sent: %v", err)
	}
	id, err := SendNext(ctx, e.s, e.admin, e.company, n.Seen, def)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DraftBody(ctx, e.s, e.admin, e.company, id)
	if err != nil || got.Type != verify.TypeState {
		t.Fatalf("the waiting draft: %+v, %v", got, err)
	}
	var sent verify.StateDraft
	if err := json.Unmarshal(got.Body, &sent, json.RejectUnknownMembers(true)); err != nil ||
		!slices.Equal(sent.DefaultNew, []string{"new"}) || sent.Settings.UpdateTime != "12:00" {
		t.Fatalf("the waiting draft's body: %+v, %v", sent, err)
	}
	_, _, recs, err := audit.Check(ctx, e.s, store.Who{Account: e.admin}, audit.CompanyChain(e.company), nil)
	if err != nil || recs[len(recs)-1].Entry.Action != "state.sent" {
		t.Fatalf("the audit log: %v", err)
	}
	// Too many waiting: none more
	for range MaxDrafts - 2 {
		if _, err := SaveDraft(ctx, e.s, e.admin, e.company, verify.TypeState, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := SendNext(ctx, e.s, e.admin, e.company, n.Seen, def); !errors.Is(err, ErrTooMany) {
		t.Fatalf("one draft too many: %v", err)
	}

	// People's rights are sent: their new keys are taken in wmanager-sign with their fingerprints typed
	e2 := setup(t)
	n2, _ := NextState(ctx, e2.s, e2.admin, e2.company, def)
	if n2, err = EditNext(ctx, e2.s, e2.admin, e2.company, n2.Seen, def, func(d *verify.StateDraft) error {
		d.People = []verify.Person{{Name: "Ewa", Keys: []verify.Key{newPersonKey(t)}, Groups: []string{}, Computers: []string{},
			Rights: []string{"jobs"}, Secrets: []string{}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := SendNext(ctx, e2.s, e2.admin, e2.company, n2.Seen, def); err != nil {
		t.Fatalf("a draft with people not sent: %v", err)
	}

	// Without the agent's release and version, nothing is sent; once the server has its agent, a saved draft that
	// named none takes its
	e3 := setup(t)
	n3, _ := NextState(ctx, e3.s, e3.admin, e3.company, Defaults{})
	if n3, err = EditNext(ctx, e3.s, e3.admin, e3.company, n3.Seen, Defaults{}, setDefault("all")); err != nil {
		t.Fatal(err)
	}
	if _, err := SendNext(ctx, e3.s, e3.admin, e3.company, n3.Seen, Defaults{}); !errors.Is(err, ErrNoRelease) {
		t.Fatalf("a draft without a release sent: %v", err)
	}
	n3, _ = NextState(ctx, e3.s, e3.admin, e3.company, def)
	if n3.Draft.Release != def.Release || n3.Draft.Version.Name != def.Version {
		t.Fatalf("the agent's release, later: %+v", n3.Draft)
	}
	if _, err := SendNext(ctx, e3.s, e3.admin, e3.company, n3.Seen, def); err != nil {
		t.Fatalf("sent with the agent's release: %v", err)
	}
}

// A company with a state starts its next one from it; one kept since is seen; the state signed from the next
// one settles it.
func TestNextStateFromState(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	def := Defaults{Release: strings.Repeat("99", 32), Version: "v9.0.0"}
	keep := func(serial int64) {
		t.Helper()
		signed := e.state(e.key, serial, server, map[string][]byte{"groups/office/choco-reqs.txt": []byte("7zip\n")}, nil)
		draft, err := SaveDraft(ctx, e.s, e.admin, e.company, verify.TypeState, []byte(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, signed, draft, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := PutFile(ctx, e.s, e.admin, e.company, []byte("7zip\n")); err != nil {
		t.Fatal(err)
	}
	keep(1)
	n, err := NextState(ctx, e.s, e.admin, e.company, def)
	if err != nil || n.Revision != 0 || n.Base != (verify.Position{Admins: 1, Serial: 1}) || n.Draft.Release != strings.Repeat("ab", 32) ||
		n.Draft.Version.Name != "v1.0.0" || len(n.Draft.Files) != 1 || n.Behind() {
		t.Fatalf("a draft from the state: %+v, %v", n, err)
	}
	// Seen, then a state kept: the page is refused, the draft made again from it
	seen := n.Seen
	keep(2)
	if _, err := SendNext(ctx, e.s, e.admin, e.company, seen, def); err != nil {
		// the same content: state 2 is state 1 again, so what was seen still is
		t.Fatalf("the same content sent: %v", err)
	}
	// Edited, then a state kept that isn't it: behind
	n, _ = NextState(ctx, e.s, e.admin, e.company, def)
	if n, err = EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error {
		d.Default = []string{"all"}
		return nil
	}); err != nil || n.Base.Serial != 2 || n.Behind() {
		t.Fatalf("an edit: %+v, %v", n, err)
	}
	keep(3)
	if n, _ = NextState(ctx, e.s, e.admin, e.company, def); !n.Behind() || n.Newest.Serial != 3 || n.Base.Serial != 2 {
		t.Fatalf("behind state 3: %+v", n)
	}
	// Edited back to what is then signed: settled, made from that state again
	if n, err = EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error {
		d.Default = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	keep(4)
	if n, _ = NextState(ctx, e.s, e.admin, e.company, def); n.Revision != 0 || n.Base.Serial != 4 || n.Behind() {
		t.Fatalf("settled by state 4: %+v", n)
	}

	// Sent, then edited on, then the sent draft signed: made from that state on, not behind
	if n, err = EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error {
		d.Default, d.Secrets = []string{"all"}, []string{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sent, err := SendNext(ctx, e.s, e.admin, e.company, n.Seen, def)
	if err != nil {
		t.Fatal(err)
	}
	if n, err = EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error {
		d.DefaultNew = []string{"new"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	signed := e.state(e.key, 5, server, map[string][]byte{"groups/office/choco-reqs.txt": []byte("7zip\n")}, nil)
	if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, signed, sent, nil); err != nil {
		t.Fatal(err)
	}
	if n, _ = NextState(ctx, e.s, e.admin, e.company, def); n.Revision == 0 || n.Base.Serial != 5 || n.Behind() {
		t.Fatalf("the sent draft signed: %+v", n)
	}
}

// The maintenance (v1.1): none while a computer's agent doesn't take it, the default once all do; a state signed
// with it keeps it in a draft saved before, which settles by it; a computer of v1.0 after doesn't drop it.
func TestNextStateMaintenance(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	def := Defaults{Release: strings.Repeat("ab", 32), Version: "v1.0.0"}
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := NextState(ctx, e.s, e.admin, e.company, def); n.Draft.Maintenance != nil || n.Computers != 0 {
		t.Fatalf("no computer: %+v", n.Draft.Maintenance)
	}
	exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'PC')`, strings.Repeat("a", 64), e.company)
	// A draft saved now, without it
	n, _ := NextState(ctx, e.s, e.admin, e.company, def)
	if n.Draft.Maintenance != nil || n.Old != 1 {
		t.Fatalf("a computer of v1.0: %+v %d", n.Draft.Maintenance, n.Old)
	}
	if _, err := EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error {
		d.Default = []string{"all"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE computers SET state_level = 3`)
	if n, _ := NextState(ctx, e.s, e.admin, e.company, def); n.Draft.Maintenance == nil || !n.Draft.Maintenance.Restart {
		t.Fatalf("every computer takes it: %+v", n.Draft.Maintenance)
	}
	// A state signed with it; the saved draft (without) reads with it, and the state from it settles it
	e.maintenance = verify.DefaultMaintenance()
	e.maintenance.Windows["office"] = verify.Window{Days: []string{"Friday"}, Start: "22:00", End: "02:00"}
	exec(`UPDATE computers SET state_level = 1`)
	signed := e.state(e.key, 1, server, nil, nil)
	if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, signed, "", nil); err != nil {
		t.Fatal(err)
	}
	n, _ = NextState(ctx, e.s, e.admin, e.company, def)
	if m := n.Draft.Maintenance; m == nil || m.Windows["office"].Start != "22:00" || n.Revision == 0 {
		t.Fatalf("the signed one's, a computer of v1.0 or not: %+v %d", m, n.Revision)
	}
}

// The secrets' order means nothing: a draft keeps them sorted, as a state's draft has them.
func TestNextStateSecretsInOrder(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	def := Defaults{Release: strings.Repeat("ab", 32), Version: "v1.0.0"}
	n, _ := NextState(ctx, e.s, e.admin, e.company, def)
	n, err := EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error {
		d.Secrets = []string{"Wifi", "Alarm"}
		return nil
	})
	if err != nil || !slices.Equal(n.Draft.Secrets, []string{"Alarm", "Wifi"}) {
		t.Fatalf("%+v, %v", n.Draft.Secrets, err)
	}
}

// newPersonKey is a key no administrator has.
func newPersonKey(t *testing.T) verify.Key {
	t.Helper()
	k, err := softkey.New(verify.ES256)
	if err != nil {
		t.Fatal(err)
	}
	return k.ListKey()
}

// The next state drafted with an action's others (v1.3, 31b-2): made from the newest state, nil when the action
// changes nothing; refused while the next state differs from the newest (edited back to it, drafted) or a state draft
// waits, unless the next state is sent with the change already; the next state saved as drafted.
func TestNextDraft(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	def := Defaults{Release: strings.Repeat("99", 32), Version: "v9.0.0"}
	draft := func(edit func(*verify.StateDraft) error) (*NewDraft, error) {
		t.Helper()
		var out *NewDraft
		err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			var err error
			out, err = NextDraft(ctx, tx, e.admin, e.company, def, edit)
			return err
		})
		return out, err
	}
	office := func(d *verify.StateDraft) error {
		if !slices.Contains(d.Default, "office") {
			d.Default = append(d.Default, "office")
		}
		return nil
	}
	if _, err := draft(office); !errors.Is(err, ErrNoState) {
		t.Fatalf("no state: %v", err)
	}
	signed := e.state(e.key, 1, server, nil, nil)
	if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, signed, "", nil); err != nil {
		t.Fatal(err)
	}
	if d, err := draft(func(*verify.StateDraft) error { return nil }); d != nil || err != nil {
		t.Fatalf("nothing changed: %+v %v", d, err)
	}
	n, err := NextState(ctx, e.s, e.admin, e.company, def)
	if err != nil || n.Revision != 0 {
		t.Fatalf("the next state kept for nothing: %+v %v", n, err)
	}
	// Edited: refused; edited back: drafted
	before := slices.Clone(n.Draft.Default)
	if n, err = EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error { d.Default = []string{"x"}; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := draft(office); !errors.Is(err, ErrNextEdited) {
		t.Fatalf("the next state edited: %v", err)
	}
	if n, err = EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error { d.Default = before; return nil }); err != nil {
		t.Fatal(err)
	}
	d, err := draft(office)
	if err != nil || d == nil || d.Type != verify.TypeState || d.sent == nil {
		t.Fatalf("edited back: %+v %v", d, err)
	}
	n, err = NextState(ctx, e.s, e.admin, e.company, def)
	if err != nil || !slices.Contains(n.Draft.Default, "office") || n.Revision != 3 || n.Base != (verify.Position{Admins: 1, Serial: 1}) {
		t.Fatalf("the next state as drafted: %+v %v", n, err)
	}
	// A state draft waiting: refused, the next state as it is aside
	if _, err := EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, func(d *verify.StateDraft) error { d.Default = before; return nil }); err != nil {
		t.Fatal(err)
	}
	id, err := SaveDraft(ctx, e.s, e.admin, e.company, verify.TypeState, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := draft(office); !errors.Is(err, ErrNextEdited) {
		t.Fatalf("a state draft waiting: %v", err)
	}
	// The next state with the change, not sent: refused; sent: nothing more to draft; another state draft waiting
	// without it: refused
	if n, err = NextState(ctx, e.s, e.admin, e.company, def); err != nil {
		t.Fatal(err)
	}
	if n, err = EditNext(ctx, e.s, e.admin, e.company, n.Seen, def, office); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM drafts WHERE id = $1`, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := draft(office); !errors.Is(err, ErrNextEdited) {
		t.Fatalf("the change in a next state not sent: %v", err)
	}
	if _, err := SendNext(ctx, e.s, e.admin, e.company, n.Seen, def); err != nil {
		t.Fatal(err)
	}
	if d, err := draft(office); d != nil || err != nil {
		t.Fatalf("the change in the next state sent: %+v %v", d, err)
	}
	if _, err := SaveDraft(ctx, e.s, e.admin, e.company, verify.TypeState, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := draft(office); !errors.Is(err, ErrNextEdited) {
		t.Fatalf("another state draft waiting without the change: %v", err)
	}
}
