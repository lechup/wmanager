package audit_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// EachUnchecked gives what ReadUnchecked returns, the anchor first and then each entry in order, without checking the
// links (a broken chain as it is stored), to whom ReadUnchecked would; an error from either function ends it at once.
func TestEachUnchecked(t *testing.T) {
	d := storetest.NewDB(t)
	s, ctx := d.Store, context.Background()
	chain := audit.ServerChain
	owner, err := accounts.CreateAccount(ctx, s, accounts.SystemActor, "owner@example.com", "", "a long enough password", true)
	if err != nil {
		t.Fatal(err)
	}
	member, err := accounts.CreateAccount(ctx, s, accounts.Actor{AccountID: owner}, "m@example.com", "", "a long enough password", false)
	if err != nil {
		t.Fatal(err)
	}
	appendN(t, s, chain, "", 6)
	same := func(what string, who store.Who) int {
		t.Helper()
		want, wantAnchor, err := audit.ReadUnchecked(ctx, s, who, chain)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		var anchor *audit.Anchor
		var got []audit.Record
		anchored := false
		err = audit.EachUnchecked(ctx, s, who, chain, func(a *audit.Anchor) error {
			if anchored || got != nil {
				return errors.New("the anchor twice, or after an entry")
			}
			anchored, anchor = true, a
			return nil
		}, func(r audit.Record) error {
			if !anchored {
				return errors.New("an entry before the anchor")
			}
			got = append(got, r)
			return nil
		})
		if err != nil || (anchor == nil) != (wantAnchor == nil) || (anchor != nil && *anchor != *wantAnchor) || len(got) != len(want) {
			t.Fatalf("%s: %v, %d entries, %v; want %v, %d", what, anchor, len(got), err, wantAnchor, len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i].Raw, want[i].Raw) || got[i].Hash != want[i].Hash || got[i].Entry.Seq != want[i].Entry.Seq ||
				got[i].Entry.Action != want[i].Entry.Action {
				t.Fatalf("%s: entry %d is %+v, want %+v", what, i, got[i], want[i])
			}
		}
		var a, b bytes.Buffer
		if err := audit.ExportJSON(&a, wantAnchor, want); err != nil {
			t.Fatal(err)
		}
		if err := audit.ExportJSON(&b, anchor, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a.Bytes(), b.Bytes()) {
			t.Fatalf("%s: the export\n%s\nwant\n%s", what, b.Bytes(), a.Bytes())
		}
		return len(got)
	}

	if n := same("a whole chain", store.System); n < 6 {
		t.Fatalf("a whole chain: %d entries", n)
	}
	// One cut: its anchor first
	age(t, s, chain, 4, 800)
	if a, _, err := cut(s, chain, 730); err != nil || a == nil {
		t.Fatalf("the cut: %v %v", a, err)
	}
	same("a cut chain", store.System)
	// An entry changed, as only a superuser can: given as stored
	su := storetest.Superuser(t, s)
	defer su.Close(ctx)
	if _, err := su.Exec(ctx, `SET session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	tag, err := su.Exec(ctx, `UPDATE audit_log SET entry = convert_to(replace(convert_from(entry, 'UTF8'), '"i":5', '"i":9'), 'UTF8')
	                          WHERE chain = 'server' AND position('"i":5' in convert_from(entry, 'UTF8')) > 0`)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("changing an entry: %v", err)
	}
	if _, _, err := audit.Read(ctx, s, store.System, chain); !errors.Is(err, audit.ErrBroken) {
		t.Fatalf("the changed entry isn't seen: %v", err)
	}
	same("a broken chain", store.System)
	// An account that can't read it reads none
	if n := same("a member of no company", store.Who{Account: member}); n != 0 {
		t.Fatalf("a member of no company reads %d entries of the server", n)
	}

	// An error ends it at once
	stop := errors.New("stop")
	n := 0
	if err := audit.EachUnchecked(ctx, s, store.System, chain, func(*audit.Anchor) error { return nil },
		func(audit.Record) error { n++; return stop }); !errors.Is(err, stop) || n != 1 {
		t.Fatalf("an entry's error: %v after %d", err, n)
	}
	n = 0
	if err := audit.EachUnchecked(ctx, s, store.System, chain, func(*audit.Anchor) error { return stop },
		func(audit.Record) error { n++; return nil }); !errors.Is(err, stop) || n != 0 {
		t.Fatalf("the anchor's error: %v after %d", err, n)
	}
}
