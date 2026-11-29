package statements

import (
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

func TestNextState(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	def := Defaults{Release: strings.Repeat("ab", 32), Version: "v1.0.0"}

	// Never saved, no state: today's example settings and the server's agent
	n, err := NextState(ctx, e.s, e.admin, e.company, def)
	if err != nil || n.Revision != 0 || n.From != 0 || n.Draft.Release != def.Release || n.Draft.Version.Name != "v1.0.0" ||
		n.Draft.Settings.UpdateTime != "12:00" || n.Draft.Computers == nil || n.Draft.People == nil {
		t.Fatalf("a first draft: %+v, %v", n, err)
	}
	for name, who := range map[string]string{"a person": e.person, "an outsider": e.outside} {
		if _, err := NextState(ctx, e.s, who, e.company, def); !errors.Is(err, ErrNotAdmin) && !errors.Is(err, ErrNotMember) {
			t.Errorf("%s reads the next state: %v", name, err)
		}
		if _, err := SaveNext(ctx, e.s, who, e.company, 0, n.Draft); !errors.Is(err, ErrNotAdmin) && !errors.Is(err, ErrNotMember) {
			t.Errorf("%s saves the next state: %v", name, err)
		}
	}

	// Saved from revision 0; then edited from 1 by two at once: the second refused, nothing lost
	d := n.Draft
	d.Default = []string{"all"}
	rev, err := SaveNext(ctx, e.s, e.admin, e.company, 0, d)
	if err != nil || rev != 1 {
		t.Fatalf("saving the first draft: %d, %v", rev, err)
	}
	if _, err := SaveNext(ctx, e.s, e.admin, e.company, 0, d); !errors.Is(err, ErrChanged) {
		t.Fatalf("a second first draft: %v", err)
	}
	d.DefaultNew = []string{"new"}
	if rev, err = SaveNext(ctx, e.s, e.admin, e.company, 1, d); err != nil || rev != 2 {
		t.Fatalf("an edit: %d, %v", rev, err)
	}
	other := d
	other.Default = []string{"else"}
	if _, err := SaveNext(ctx, e.s, e.admin, e.company, 1, other); !errors.Is(err, ErrChanged) {
		t.Fatalf("an edit of an older revision: %v", err)
	}
	n, err = NextState(ctx, e.s, e.admin, e.company, def)
	if err != nil || n.Revision != 2 || !slices.Equal(n.Draft.Default, []string{"all"}) ||
		!slices.Equal(n.Draft.DefaultNew, []string{"new"}) || n.UpdatedBy != "admin@example.com" {
		t.Fatalf("read back: %+v, %v", n, err)
	}

	// A draft checked as its state will be: a bad one isn't saved
	bad := d
	bad.Files = map[string]string{"groups/office/CON.txt": strings.Repeat("ef", 32)}
	if _, err := SaveNext(ctx, e.s, e.admin, e.company, 2, bad); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a device's name saved: %v", err)
	}
	bad = d
	bad.Secrets = []string{"Wifi", "Wifi"}
	if _, err := SaveNext(ctx, e.s, e.admin, e.company, 2, bad); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a secret twice saved: %v", err)
	}

	// Sent: a waiting draft for wmanager-sign, as saved, in the audit log; not when another revision is shown
	if _, err := SendNext(ctx, e.s, e.admin, e.company, 1, def); !errors.Is(err, ErrChanged) {
		t.Fatalf("an older revision sent: %v", err)
	}
	id, err := SendNext(ctx, e.s, e.admin, e.company, 2, def)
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
	_, recs, err := audit.Check(ctx, e.s, store.Who{Account: e.admin}, audit.CompanyChain(e.company), nil)
	if err != nil || recs[len(recs)-1].Entry.Action != "state.sent" {
		t.Fatalf("the audit log: %v", err)
	}

	// Without the agent's release and version, nothing is sent
	other2 := setup(t)
	if _, err := SendNext(ctx, other2.s, other2.admin, other2.company, 0, Defaults{}); !errors.Is(err, ErrNoRelease) {
		t.Fatalf("a draft without a release sent: %v", err)
	}
}

// A company with a state starts its next one from it.
func TestNextStateFromState(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	signed := e.state(e.key, 1, server, map[string][]byte{"groups/office/choco-reqs.txt": []byte("7zip\n")}, nil)
	draft, err := SaveDraft(ctx, e.s, e.admin, e.company, verify.TypeState, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PutFile(ctx, e.s, e.admin, e.company, []byte("7zip\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, signed, draft, nil); err != nil {
		t.Fatal(err)
	}
	n, err := NextState(ctx, e.s, e.admin, e.company, Defaults{Release: strings.Repeat("99", 32), Version: "v9.0.0"})
	if err != nil || n.Revision != 0 || n.From != 1 || n.Draft.Release != strings.Repeat("ab", 32) ||
		n.Draft.Version.Name != "v1.0.0" || len(n.Draft.Files) != 1 {
		t.Fatalf("a draft from the state: %+v, %v", n, err)
	}
}
