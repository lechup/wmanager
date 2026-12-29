package audit_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// each reads a chain with EachUnchecked in pages of page, calling during(the entry's place) after each entry given.
func each(s *store.Store, who store.Who, chain string, page int, during func(int)) (*audit.Anchor, []audit.Record, error) {
	var anchor *audit.Anchor
	var got []audit.Record
	anchored := false
	err := audit.EachUnchecked(context.Background(), s, who, chain, page, func(a *audit.Anchor) error {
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
		if during != nil {
			during(len(got))
		}
		return nil
	})
	return anchor, got, err
}

// sameAs says whether what EachUnchecked gave is what ReadUnchecked returned, and exports the same bytes.
func sameAs(t *testing.T, what string, anchor *audit.Anchor, got []audit.Record, wantAnchor *audit.Anchor, want []audit.Record) {
	t.Helper()
	if (anchor == nil) != (wantAnchor == nil) || (anchor != nil && *anchor != *wantAnchor) || len(got) != len(want) {
		t.Fatalf("%s: %v, %d entries; want %v, %d", what, anchor, len(got), wantAnchor, len(want))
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
}

// EachUnchecked gives what ReadUnchecked returns, the anchor first and then each entry in order, a page at a time
// (each read in a transaction of its own, given out after it), without checking the links (a broken chain as it is
// stored), to whom ReadUnchecked would; only the entries up to the newest when it began; entries gone before they are
// read (a cut past them, or taken away) end it; an error from either function ends it at once.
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
		for _, page := range []int{1, 2, 3, 1000} {
			anchor, got, err := each(s, who, chain, page, nil)
			if err != nil {
				t.Fatalf("%s, pages of %d: %v", what, page, err)
			}
			sameAs(t, fmt.Sprintf("%s, pages of %d", what, page), anchor, got, wantAnchor, want)
		}
		return len(want)
	}

	n := same("a whole chain", store.System)
	if n < 6 {
		t.Fatalf("a whole chain: %d entries", n)
	}
	// Entries added while it reads aren't given: those up to the newest when it began, as ReadUnchecked then
	want, wantAnchor, err := audit.ReadUnchecked(ctx, s, store.System, chain)
	if err != nil {
		t.Fatal(err)
	}
	anchor, got, err := each(s, store.System, chain, 2, func(i int) {
		if i == 1 {
			appendN(t, s, chain, "", 3)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	sameAs(t, "entries added meanwhile", anchor, got, wantAnchor, want)

	// A cut past the entries given, before the next page: refused
	age(t, s, chain, 4, 800)
	if _, _, err := each(s, store.System, chain, 1, func(i int) {
		if i == 1 {
			if a, _, err := cut(s, chain, 730); err != nil || a == nil || a.Seq != 4 {
				t.Fatalf("the cut: %v %v", a, err)
			}
		}
	}); !errors.Is(err, audit.ErrChangedWhileRead) {
		t.Fatalf("a cut past the entries given: %v", err)
	}
	// Cut: its anchor first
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
	calls := 0
	if err := audit.EachUnchecked(ctx, s, store.System, chain, 2, func(*audit.Anchor) error { return nil },
		func(audit.Record) error { calls++; return stop }); !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("an entry's error: %v after %d", err, calls)
	}
	calls = 0
	if err := audit.EachUnchecked(ctx, s, store.System, chain, 2, func(*audit.Anchor) error { return stop },
		func(audit.Record) error { calls++; return nil }); !errors.Is(err, stop) || calls != 0 {
		t.Fatalf("the anchor's error: %v after %d", err, calls)
	}

	// The entries not read yet taken away (as only a superuser can): refused, not a chain cut short that looks whole
	if _, _, err := each(s, store.System, chain, 1, func(i int) {
		if i == 1 {
			if _, err := su.Exec(ctx, `DELETE FROM audit_log WHERE chain = 'server' AND seq > (SELECT min(seq) FROM audit_log WHERE chain = 'server')`); err != nil {
				t.Fatal(err)
			}
		}
	}); !errors.Is(err, audit.ErrChangedWhileRead) {
		t.Fatalf("entries taken away: %v", err)
	}
}
