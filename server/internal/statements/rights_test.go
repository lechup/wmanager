package statements

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/internal/store/storetest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// A person's rights in the panel (decided 2026-12-01): their units resolved from the newest state (the default groups
// too, groups whatever their case, single computers), a computer the state doesn't list in no one's units; an
// administrator's scope everything; set by an administrator only, for a person, with rights, groups and computers that
// are ones.
func TestMemberRights(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	pc := func(n string) string { x := sha256.Sum256([]byte(n)); return hex.EncodeToString(x[:]) }
	office, finance, other, unlisted := pc("office"), pc("finance"), pc("other"), pc("unlisted")
	db := storetest.Superuser(t, e.s)
	for name, id := range map[string]string{"OFFICE-01": office, "FIN-01": finance, "OTHER-01": other, "NEW-01": unlisted} {
		if _, err := db.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', $3)`,
			id, e.company, name); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: time.Now().UTC().Truncate(time.Second),
		Company: e.chain.CompanyID(), Admins: 1, Serial: 1, Server: server, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Default: []string{"all"}, DefaultNew: []string{"Office"},
		Computers: []verify.Computer{{ID: office, Name: "OFFICE-01", Groups: []string{"Office"}},
			{ID: finance, Name: "FIN-01", Groups: []string{"finance"}}, {ID: other, Name: "OTHER-01", Groups: []string{}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	st, err := e.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, st, "", nil); err != nil {
		t.Fatal(err)
	}

	// No rights yet: nothing; an administrator everything
	if sc, err := ScopeOf(ctx, e.s, e.person, e.company); err != nil || sc.All || sc.Any(RightData) || sc.May(RightData, office) {
		t.Fatalf("a person without rights: %+v %v", sc, err)
	}
	if sc, err := ScopeOf(ctx, e.s, e.admin, e.company); err != nil || !sc.All || !sc.May(RightActions, unlisted) {
		t.Fatalf("an administrator: %+v %v", sc, err)
	}
	if _, err := ScopeOf(ctx, e.s, e.outside, e.company); !errors.Is(err, ErrNotMember) {
		t.Fatalf("another company's: %v", err)
	}

	// Set by an administrator only, for a person, with rights, groups and computers that are ones
	for name, c := range map[string]struct {
		by, whom string
		mr       MemberRights
		want     error
	}{
		"a person":               {e.person, e.person, MemberRights{Rights: []string{RightData}}, ErrNotAdmin},
		"an administrator's":     {e.admin, e.admin, MemberRights{Rights: []string{RightData}}, ErrNotPerson},
		"a right that isn't":     {e.admin, e.person, MemberRights{Rights: []string{"jobs"}}, ErrBadRights},
		"a group that isn't":     {e.admin, e.person, MemberRights{Rights: []string{RightData}, Groups: []string{"../x"}}, ErrBadRights},
		"another's computer":     {e.admin, e.person, MemberRights{Rights: []string{RightData}, Computers: []string{pc("nowhere")}}, ErrBadRights},
		"a computer in capitals": {e.admin, e.person, MemberRights{Rights: []string{RightData}, Computers: []string{strings.ToUpper(office)}}, ErrBadRights},
	} {
		if err := SetMemberRights(ctx, e.s, c.by, e.company, c.whom, c.mr); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}

	// "data" for the group office (written in another case) and the single computer OTHER-01, "actions" with it:
	// OFFICE-01 and OTHER-01, not FIN-01, nor NEW-01, which the state doesn't list (whatever default_new holds)
	if err := SetMemberRights(ctx, e.s, e.admin, e.company, e.person, MemberRights{Rights: []string{RightData, RightActions, RightData},
		Groups: []string{"office", "OFFICE", " "}, Computers: []string{other, unlisted}}); err != nil {
		t.Fatal(err)
	}
	sc, err := ScopeOf(ctx, e.s, e.person, e.company)
	if err != nil || sc.All {
		t.Fatalf("the person's scope: %v", err)
	}
	for id, want := range map[string]bool{office: true, other: true, finance: false, unlisted: false} {
		if sc.May(RightData, id) != want || sc.May(RightActions, id) != want {
			t.Errorf("%s: %v, want %v", id[:8], sc.May(RightData, id), want)
		}
	}
	if sc.Count(RightData) != 2 {
		t.Errorf("counted %d", sc.Count(RightData))
	}
	all, err := MemberRightsOf(ctx, e.s, e.person, e.company)
	if mr := all[e.person]; err != nil || strings.Join(mr.Rights, ",") != "data,actions" || strings.Join(mr.Groups, ",") != "office" ||
		len(mr.Computers) != 2 {
		t.Fatalf("kept: %+v %v", all, err)
	}

	// The default group gives every computer the state lists
	if err := SetMemberRights(ctx, e.s, e.admin, e.company, e.person, MemberRights{Rights: []string{RightData}, Groups: []string{"ALL"}}); err != nil {
		t.Fatal(err)
	}
	if sc, _ := ScopeOf(ctx, e.s, e.person, e.company); sc.Count(RightData) != 3 || sc.Any(RightActions) || sc.May(RightData, unlisted) {
		t.Fatalf("the default group: %d", sc.Count(RightData))
	}

	// A person's action: on the computers of their units only, with the right "actions"
	if _, err := StartAction(ctx, e.s, e.person, e.company, "restart", []string{office}, nil, time.Now()); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("a person without the right \"actions\" starts one: %v", err)
	}
}
