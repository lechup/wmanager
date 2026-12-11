package audit_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// age makes a chain's entries up to upto look added days ago, as only a superuser can (the triggers skipped).
func age(t *testing.T, s *store.Store, chain string, upto int64, days int) {
	t.Helper()
	ctx := context.Background()
	su := storetest.Superuser(t, s)
	defer su.Close(ctx)
	if _, err := su.Exec(ctx, `SET session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err := su.Exec(ctx, `UPDATE audit_log SET added = now() - make_interval(days => $3) WHERE chain = $1 AND seq <= $2`,
		chain, upto, days); err != nil {
		t.Fatal(err)
	}
}

func cut(s *store.Store, chain string, keep int) (*audit.Anchor, int64, error) {
	var a *audit.Anchor
	var n int64
	err := s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		var err error
		a, n, err = audit.Cut(context.Background(), tx, chain, "", keep)
		return err
	})
	return a, n, err
}

// sqlCut calls the database's function as the server's role would, without Cut's choice of the entries.
func sqlCut(s *store.Store, chain string, upto int64) error {
	return s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `SELECT wm_audit_cut($1, $2)`, chain, upto)
		return err
	})
}

// TestCut: a chain loses its entries past its period, but its newest, and is checked from its anchor; the database
// refuses any other deleting.
func TestCut(t *testing.T) {
	d := storetest.NewDB(t)
	s, ctx := d.Store, context.Background()
	chain := audit.ServerChain
	appendN(t, s, chain, "", 6)
	before, _, err := audit.Read(ctx, s, store.System, chain)
	if err != nil {
		t.Fatal(err)
	}

	// Nothing is old enough yet
	if a, n, err := cut(s, chain, 730); err != nil || a != nil || n != 0 {
		t.Fatalf("a cut of a young chain: %v %d %v", a, n, err)
	}
	if err := sqlCut(s, chain, 2); err == nil || !strings.Contains(err.Error(), "less than 730 days") {
		t.Fatalf("the database cuts young entries: %v", err)
	}

	// Entries 1 to 4 are 800 days old, the rest new: a period of 1000 days keeps them, 730 cuts them
	age(t, s, chain, 4, 800)
	if a, _, err := cut(s, chain, 1000); err != nil || a != nil {
		t.Fatalf("a cut within the period: %v %v", a, err)
	}
	a, n, err := cut(s, chain, 730)
	if err != nil || a == nil || n != 4 || a.Seq != 4 || a.Hash != before[3].Hash {
		t.Fatalf("the cut: %v %d %v", a, n, err)
	}
	head, anchor, err := audit.Verify(ctx, s, store.System, chain, nil)
	if err != nil || anchor == nil || *anchor != *a || head.Seq != 7 {
		t.Fatalf("checked from the anchor: %v %v %v", head, anchor, err)
	}
	recs, _, err := audit.Read(ctx, s, store.System, chain)
	if err != nil || len(recs) != 3 || recs[0].Entry.Seq != 5 || recs[2].Entry.Action != "audit.cut" ||
		recs[2].Entry.Details["seq"] != 4.0 || recs[2].Entry.Details["hash"] != hex.EncodeToString(a.Hash[:]) {
		t.Fatalf("after the cut: %+v %v", recs, err)
	}
	// Nothing more: the next entries are new
	if a, _, err := cut(s, chain, 730); err != nil || a != nil {
		t.Fatalf("a second cut: %v %v", a, err)
	}

	// Heads seen: after the anchor, linked; at it, its hash; before it, by when they were seen
	now := time.Now()
	at := func(seq int64) *audit.Head { return &audit.Head{Chain: chain, Seq: seq, Hash: before[seq-1].Hash} }
	for _, c := range []struct {
		seen   *audit.Head
		seenAt time.Time
		keep   int
		want   error
	}{
		{at(5), time.Time{}, 730, nil},
		{at(4), time.Time{}, 730, nil},
		{at(2), now.AddDate(0, 0, -800), 730, nil},
		{at(2), now.AddDate(0, 0, -730), 730, nil},             // a day's leeway
		{at(2), now.AddDate(0, 0, -728), 730, audit.ErrBroken}, // seen within the period: it can't have been cut
		{at(2), now.AddDate(0, 0, -800), 1000, audit.ErrBroken},
		{at(2), time.Time{}, 730, audit.ErrSeenWhen},
		{at(5), time.Time{}, 0, audit.ErrBroken}, // a chain kept whole
	} {
		_, anchor, err := audit.Verify(ctx, s, store.System, chain, c.seen)
		if err == nil {
			err = audit.Judge(anchor, c.seen, c.seenAt, c.keep, now)
		}
		if !errors.Is(err, c.want) || (c.want == nil && err != nil) {
			t.Errorf("seen #%d at %v, kept %d: %v, want %v", c.seen.Seq, c.seenAt, c.keep, err, c.want)
		}
	}
	other := *at(4)
	other.Hash[0] ^= 1
	if _, _, err := audit.Verify(ctx, s, store.System, chain, &other); !errors.Is(err, audit.ErrBroken) {
		t.Fatalf("an anchor with another hash than the head seen: %v", err)
	}
	other = *at(5)
	other.Hash[0] ^= 1
	if _, _, err := audit.Verify(ctx, s, store.System, chain, &other); !errors.Is(err, audit.ErrBroken) {
		t.Fatalf("a head seen after the anchor with another hash: %v", err)
	}

	// The export starts with the anchor
	var j bytes.Buffer
	if err := audit.ExportJSON(&j, anchor, recs); err != nil {
		t.Fatal(err)
	}
	if first, _, _ := strings.Cut(j.String(), "\n"); !strings.HasPrefix(first, `{"anchor":{"seq":4,"hash":"`+
		hex.EncodeToString(a.Hash[:])+`","cut_at":"`) {
		t.Fatalf("the export's first line: %s", first)
	}

	// The database's limits, for the server's role
	age(t, s, chain, 7, 800)
	for _, c := range []struct {
		name string
		sql  string
		want string
	}{
		{"a delete", `DELETE FROM audit_log WHERE chain = 'server'`, "permission denied"},
		{"a delete with the mark set by hand", `SELECT set_config('wmanager.audit_cut', 'server', true);
		                                          DELETE FROM audit_log WHERE chain = 'server'`, "permission denied"},
		{"an anchor written", `UPDATE audit_anchors SET seq = 6`, "permission denied"},
		{"the newest entry cut", `SELECT wm_audit_cut('server', 7)`, "never the newest"},
		{"an entry cut already", `SELECT wm_audit_cut('server', 3)`, "cut already"},
		{"a chain that isn't", `SELECT wm_audit_cut('company:nothing', 1)`, "no chain"},
	} {
		err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, c.sql); return err })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// A temporary table of the caller's isn't the function's (its search_path is fixed): the cut goes on (and is
	// rolled back)
	rollback := errors.New("rollback")
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE audit_anchors (chain text, seq bigint) ON COMMIT DROP;
		                           INSERT INTO audit_anchors VALUES ('server', 100)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT wm_audit_cut('server', 6)`); err != nil {
			return err
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatalf("a cut with a temporary table of the caller's: %v", err)
	}
	// Outside the server's own work
	if err := s.Tx(ctx, store.Who{}, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, `SELECT wm_audit_cut('server', 6)`); return err }); err == nil ||
		!strings.Contains(err.Error(), "own work only") {
		t.Fatalf("a cut outside the server's own work: %v", err)
	}
	// The time an entry was added is the database's, whatever the insert says
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE audit_heads SET seq = 8 WHERE chain = 'server'`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO audit_log (chain, seq, entry, hash, added) VALUES ('server', 8, '{}', $1, '2000-01-01')`,
			make([]byte, 32))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var old bool
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT added < now() - interval '1 day' FROM audit_log WHERE chain = 'server' AND seq = 8`).Scan(&old)
	}); err != nil || old {
		t.Fatalf("an entry's time as the insert says: %v %v", old, err)
	}

	// The tables' owner deletes only through the function
	own, err := pgx.Connect(ctx, d.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close(ctx)
	if _, err := own.Exec(ctx, `DELETE FROM audit_log WHERE chain = 'server' AND seq = 5`); err == nil ||
		!strings.Contains(err.Error(), "append-only") {
		t.Fatalf("the owner's delete: %v", err)
	}
	// (an update finds no row: the owner has no policy to change one)
	if tag, err := own.Exec(ctx, `UPDATE audit_log SET entry = '{}' WHERE chain = 'server' AND seq = 5`); err == nil &&
		tag.RowsAffected() != 0 {
		t.Fatalf("the owner's update: %v", tag)
	}
	if _, err := own.Exec(ctx, `TRUNCATE audit_log`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("the owner's truncate: %v", err)
	}
}

// TestCutReadBy: a company's anchor is read as its entries are, by its members only.
func TestCutReadBy(t *testing.T) {
	s, ctx := storetest.New(t), context.Background()
	var acme, member, outsider string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('m@example.com', 'x') RETURNING id`).Scan(&member); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ('o@example.com', 'x') RETURNING id`).Scan(&outsider); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO memberships (company_id, account_id, role) VALUES ($1, $2, 'admin')`, acme, member)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	chain := audit.CompanyChain(acme)
	appendN(t, s, chain, acme, 3)
	age(t, s, chain, 2, 800)
	var a *audit.Anchor
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		a, _, err = audit.Cut(ctx, tx, chain, acme, 730)
		return err
	}); err != nil || a == nil || a.Seq != 2 {
		t.Fatalf("the cut: %v %v", a, err)
	}
	if got, entries, err := audit.After(ctx, s, store.Who{Account: member}, chain, 0); err != nil || got == nil || *got != *a ||
		len(entries) != 2 {
		t.Fatalf("a member's: %v %d %v", got, len(entries), err)
	}
	if got, entries, err := audit.After(ctx, s, store.Who{Account: outsider}, chain, 0); err != nil || got != nil || len(entries) != 0 {
		t.Fatalf("an outsider's: %v %d %v", got, len(entries), err)
	}
}
