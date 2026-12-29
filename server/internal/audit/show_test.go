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

func show(t *testing.T, s *store.Store) (audit.Shown, int64) {
	t.Helper()
	before := audit.Walked()
	sh, err := audit.Show(context.Background(), s, store.System, audit.ServerChain, 100)
	if err != nil {
		t.Fatal(err)
	}
	return sh, audit.Walked() - before
}

// A page shows a chain's newest entries, checked whole once and then from where the check before ended: it reads
// only what was added since, until CheckWholeEvery passes.
func TestShow(t *testing.T) {
	s := storetest.New(t)
	h := appendN(t, s, audit.ServerChain, "", 150)
	sh, walked := show(t, s)
	if sh.Broken != nil || sh.Total != 150 || sh.Head != h || len(sh.Entries) != 100 || sh.Entries[0].Entry.Seq != 150 ||
		sh.Entries[99].Entry.Seq != 51 || sh.Entries[0].Hash != h.Hash || sh.Checked.IsZero() || walked != 150 {
		t.Fatalf("%v, %d entries, %d of %d, %d linked", sh.Broken, len(sh.Entries), sh.Head.Seq, sh.Total, walked)
	}
	checked := sh.Checked
	if sh, walked = show(t, s); sh.Broken != nil || sh.Total != 150 || walked != 0 || !sh.Checked.Equal(checked) {
		t.Fatalf("again: %v, %d of %d, %d linked", sh.Broken, sh.Head.Seq, sh.Total, walked)
	}
	h = appendN(t, s, audit.ServerChain, "", 5)
	if sh, walked = show(t, s); sh.Broken != nil || sh.Total != 155 || sh.Head != h || walked != 5 {
		t.Fatalf("5 added: %v, %d of %d, %d linked", sh.Broken, sh.Head.Seq, sh.Total, walked)
	}
	defer audit.MoveClock(audit.CheckWholeEvery)()
	if sh, walked = show(t, s); sh.Broken != nil || walked != 155 || !sh.Checked.After(checked) {
		t.Fatalf("past CheckWholeEvery: %v, %d linked, checked %v", sh.Broken, walked, sh.Checked)
	}
}

// A changed entry shows as broken: one added since the last check at once, an older one from the next whole check,
// and a chain never checked at its first page.
func TestShowBroken(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	appendN(t, s, audit.ServerChain, "", 10)
	if sh, _ := show(t, s); sh.Broken != nil {
		t.Fatal(sh.Broken)
	}
	su := storetest.Superuser(t, s)
	defer su.Close(ctx)
	if _, err := su.Exec(ctx, `SET session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	change := func(seq int64) {
		t.Helper()
		tag, err := su.Exec(ctx, `UPDATE audit_log SET entry = convert_to(replace(convert_from(entry, 'UTF8'), '"action":"test.event"',
		                          '"action":"test.other"'), 'UTF8') WHERE chain = 'server' AND seq = $1`, seq)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("changing entry %d: %v", seq, err)
		}
	}
	appendN(t, s, audit.ServerChain, "", 3)
	change(12) // added since the check
	sh, _ := show(t, s)
	if !errors.Is(sh.Broken, audit.ErrBroken) || sh.Total != 13 || len(sh.Entries) != 13 {
		t.Fatalf("a changed new entry: %v, %d of %d", sh.Broken, len(sh.Entries), sh.Total)
	}
	if !bytes.Contains(sh.Entries[1].Raw, []byte("test.other")) {
		t.Fatalf("the entries as stored: %s", sh.Entries[1].Raw)
	}

	s2 := storetest.New(t)
	appendN(t, s2, audit.ServerChain, "", 10)
	if sh, _ := show(t, s2); sh.Broken != nil {
		t.Fatal(sh.Broken)
	}
	su2 := storetest.Superuser(t, s2)
	defer su2.Close(ctx)
	su2.Exec(ctx, `SET session_replication_role = replica`)
	if tag, err := su2.Exec(ctx, `UPDATE audit_log SET entry = convert_to(replace(convert_from(entry, 'UTF8'), '"action":"test.event"',
	                              '"action":"test.other"'), 'UTF8') WHERE chain = 'server' AND seq = 3`); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("changing an old entry: %v", err)
	}
	if sh, _ := show(t, s2); sh.Broken != nil {
		t.Fatalf("an old entry changed, within CheckWholeEvery: %v", sh.Broken)
	}
	back := audit.MoveClock(audit.CheckWholeEvery)
	if sh, _ := show(t, s2); !errors.Is(sh.Broken, audit.ErrBroken) {
		t.Fatalf("an old entry changed, past CheckWholeEvery: %v", sh.Broken)
	}
	back()
	if sh, walked := show(t, s2); !errors.Is(sh.Broken, audit.ErrBroken) || walked != 0 {
		t.Fatalf("a break found stays until the next whole check: %v, %d linked", sh.Broken, walked)
	}

	s3 := storetest.New(t)
	appendN(t, s3, audit.ServerChain, "", 4)
	su3 := storetest.Superuser(t, s3)
	defer su3.Close(ctx)
	su3.Exec(ctx, `SET session_replication_role = replica`)
	su3.Exec(ctx, `UPDATE audit_heads SET seq = 3 WHERE chain = 'server'`)
	if sh, _ := show(t, s3); !errors.Is(sh.Broken, audit.ErrBroken) || sh.Total != 3 {
		t.Fatalf("a head kept behind the entries, at the first page: %v, %d", sh.Broken, sh.Total)
	}
}

// A chain cut is checked from its anchor; one cut since the check before is checked whole again.
func TestShowCut(t *testing.T) {
	s := storetest.New(t)
	appendN(t, s, audit.ServerChain, "", 6)
	if sh, _ := show(t, s); sh.Broken != nil || sh.Anchor != nil {
		t.Fatal(sh.Broken)
	}
	age(t, s, audit.ServerChain, 4, 800)
	if a, _, err := cut(s, audit.ServerChain, 730); err != nil || a == nil || a.Seq != 4 {
		t.Fatalf("the cut: %v %v", a, err)
	}
	sh, walked := show(t, s)
	if sh.Broken != nil || sh.Anchor == nil || sh.Anchor.Seq != 4 || sh.Total != 3 || len(sh.Entries) != 3 || walked != 3 {
		t.Fatalf("after the cut: %v, %d of %d, %d linked", sh.Broken, len(sh.Entries), sh.Total, walked)
	}
}

func TestShowByOutsiderSaysNothing(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	owner, _ := accounts.CreateAccount(ctx, s, accounts.SystemActor, "owner@example.com", "", "a long enough password", true)
	outsider, _ := accounts.CreateAccount(ctx, s, accounts.Actor{AccountID: owner}, "o@example.com", "", "a long enough password", false)
	acme, _ := accounts.CreateCompany(ctx, s, accounts.Actor{AccountID: owner}, "Acme")
	if _, err := audit.Show(ctx, s, store.Who{Account: outsider}, audit.CompanyChain(acme), 100); !errors.Is(err, audit.ErrNoChain) {
		t.Fatalf("an outsider shown a company's chain: %v", err)
	}
	if sh, err := audit.Show(ctx, s, store.Who{Account: owner}, audit.ServerChain, 100); err != nil || sh.Broken != nil || len(sh.Entries) == 0 {
		t.Fatalf("the owner shown the server's chain: %v %v", sh.Broken, err)
	}
}

// The export written as it is read, a page at a time, is the one made of ReadUnchecked's entries, byte for byte; with
// no transaction held while it writes, entries added meanwhile aren't in it, and a cut past what it read ends it.
func TestExportStreamed(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	appendN(t, s, audit.ServerChain, "", 6)
	age(t, s, audit.ServerChain, 4, 800)
	if _, _, err := cut(s, audit.ServerChain, 730); err != nil {
		t.Fatal(err)
	}
	recs, a, err := audit.ReadUnchecked(ctx, s, store.System, audit.ServerChain)
	if err != nil || a == nil {
		t.Fatalf("%v %v", a, err)
	}
	for _, asCSV := range []bool{false, true} {
		var want, got bytes.Buffer
		if asCSV {
			err = audit.ExportCSV(&want, recs)
		} else {
			err = audit.ExportJSON(&want, a, recs)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := audit.Export(ctx, s, store.System, audit.ServerChain, asCSV, &got); err != nil || got.String() != want.String() {
			t.Fatalf("CSV %v: %v\n%s\nwant\n%s", asCSV, err, got.String(), want.String())
		}
		for _, page := range []int{1, 2, 3} {
			got.Reset()
			if err := audit.ExportPaged(ctx, s, store.System, audit.ServerChain, asCSV, &got, page); err != nil || got.String() != want.String() {
				t.Fatalf("CSV %v, pages of %d: %v\n%s\nwant\n%s", asCSV, page, err, got.String(), want.String())
			}
		}
	}
	// Written while entries are added (each write can, no transaction being held): the newest when it began, no more
	var want bytes.Buffer
	if err := audit.ExportJSON(&want, a, recs); err != nil {
		t.Fatal(err)
	}
	adding := &during{do: func() { appendN(t, s, audit.ServerChain, "", 1) }}
	if err := audit.ExportPaged(ctx, s, store.System, audit.ServerChain, false, adding, 1); err != nil || adding.b.String() != want.String() {
		t.Fatalf("written while entries are added: %v\n%s\nwant\n%s", err, adding.b.String(), want.String())
	}
	// A cut past the entries read, while it writes: ended, not a file that looks whole
	age(t, s, audit.ServerChain, 8, 800) // (every entry old enough to go: up to the one added above)
	cutting := &during{do: func() {
		if _, _, err := cut(s, audit.ServerChain, 730); err != nil {
			t.Fatal(err)
		}
	}}
	if err := audit.ExportPaged(ctx, s, store.System, audit.ServerChain, false, cutting, 1); !errors.Is(err, audit.ErrChangedWhileRead) {
		t.Fatalf("a cut while it writes: %v", err)
	}
}

// during is a writer that does do at its first write.
type during struct {
	b    bytes.Buffer
	do   func()
	done bool
}

func (d *during) Write(p []byte) (int, error) {
	if !d.done {
		d.done = true
		d.do()
	}
	return d.b.Write(p)
}
