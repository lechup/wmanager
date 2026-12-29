package retention_test

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
	"github.com/lechup/wmanager/verify"
)

// state keeps a state of the company's with the audit log's period keep, unsigned: the server reads what it keeps.
func (f *fixture) state(company string, serial int64, keep int) {
	f.t.Helper()
	f.exec(stateRow, f.stateArgs(company, serial, keep)...)
}

// stateRow keeps a state (stateArgs).
const stateRow = `INSERT INTO statements (company_id, hash, type, serial, admins, signed, signed_by) VALUES ($1, $2, 'state', $3, 1, $4, 'test')`

// stateArgs are stateRow's values of a state of the company's with the audit log's period keep.
func (f *fixture) stateArgs(company string, serial int64, keep int) []any {
	f.t.Helper()
	zero := strings.Repeat("0", 64)
	d := verify.StateDraft{Settings: verify.DefaultSettings(), AuditKeep: keep}.Filled()
	st := verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: time.Now().UTC().Truncate(time.Second),
		Company: zero, Admins: 1, Serial: serial, Server: "https://wmanager.example", Release: zero, Computers: d.Computers,
		Default: d.Default, DefaultNew: d.DefaultNew, Files: d.Files, Version: verify.Version{Name: "v1.3.0", Files: d.Version.Files,
			Groups: d.Version.Groups}, Settings: d.Settings, Secrets: map[string]string{}, People: d.People, Actions: d.Actions,
		AuditKeep: keep}
	raw, err := verify.Marshal(st)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := verify.ParseState(raw); err != nil {
		f.t.Fatal(err)
	}
	signed, err := json.Marshal(verify.Signed{Statement: raw})
	if err != nil {
		f.t.Fatal(err)
	}
	h := sha256.Sum256(raw)
	return []any{company, h[:], serial, signed}
}

func (f *fixture) entries(chain, company string, n int) {
	f.t.Helper()
	for range n {
		if err := f.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
			_, err := audit.Append(context.Background(), tx, chain, company, "system", "test.event", nil)
			return err
		}); err != nil {
			f.t.Fatal(err)
		}
	}
}

// age makes a chain's entries up to upto look added days ago, as only a superuser can (the triggers skipped).
func (f *fixture) age(chain string, upto int64, days int) {
	f.t.Helper()
	ctx := context.Background()
	su := storetest.Superuser(f.t, f.s)
	defer su.Close(ctx)
	if _, err := su.Exec(ctx, `SET session_replication_role = replica`); err != nil {
		f.t.Fatal(err)
	}
	if _, err := su.Exec(ctx, `UPDATE audit_log SET added = now() - make_interval(days => $3) WHERE chain = $1 AND seq <= $2`,
		chain, upto, days); err != nil {
		f.t.Fatal(err)
	}
}

// TestAuditCut: the keeper cuts a company's audit log past the period its newest state signs, and the server's past
// the owner's; a chain without a period is kept whole.
func TestAuditCut(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.state(f.acme, 1, 0)
	f.state(f.acme, 2, 730) // the newest counts
	f.state(f.other, 1, 0)
	for _, c := range []struct{ chain, company string }{{audit.CompanyChain(f.acme), f.acme}, {audit.CompanyChain(f.other), f.other},
		{audit.ServerChain, ""}} {
		f.entries(c.chain, c.company, 3)
		f.age(c.chain, 2, 800)
	}

	// The owner's period of the server's audit log: 730 days at least, or none
	lim, err := retention.OwnerLimits(ctx, f.s, f.owner, 90)
	if err != nil || lim.AuditDays != 0 {
		t.Fatalf("the owner's limits: %+v %v", lim, err)
	}
	lim.AuditDays = 729
	var bad *retention.BadError
	if err := retention.SetLimits(ctx, f.s, f.owner, lim, 90, time.Now()); !errors.As(err, &bad) || bad.Kind != retention.ServerAudit {
		t.Fatalf("a period of 729 days: %v", err)
	}
	lim.AuditDays = 730
	if err := retention.SetLimits(ctx, f.s, f.owner, lim, 90, time.Now()); err != nil {
		t.Fatal(err)
	}
	if lim, err := retention.OwnerLimits(ctx, f.s, f.owner, 90); err != nil || lim.AuditDays != 730 {
		t.Fatalf("the owner's period: %+v %v", lim, err)
	}

	k := &retention.Keeper{Store: f.s, LokiKeep: 90}
	if err := k.Run(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	anchor := func(chain string) *audit.Anchor {
		t.Helper()
		var a *audit.Anchor
		if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			var err error
			a, err = audit.AnchorOf(ctx, tx, chain)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return a
	}
	if a := anchor(audit.CompanyChain(f.acme)); a == nil || a.Seq != 2 {
		t.Fatalf("Acme's audit log: %v", a)
	}
	if a := anchor(audit.CompanyChain(f.other)); a != nil {
		t.Fatalf("a company's kept whole: %v", a)
	}
	if a := anchor(audit.ServerChain); a == nil || a.Seq != 2 {
		t.Fatalf("the server's audit log: %v", a)
	}
	// Each chain checks from its anchor, and says it was cut
	for _, chain := range []string{audit.CompanyChain(f.acme), audit.ServerChain} {
		recs, a, err := audit.Read(ctx, f.s, store.System, chain)
		if err != nil || a == nil || recs[len(recs)-1].Entry.Action != "audit.cut" || recs[len(recs)-1].Entry.Details["keep_days"] != 730.0 {
			t.Fatalf("%s after the cut: %v %v", chain, a, err)
		}
	}

	// The next turn, the same day: nothing more (the new entries are young), and no entry of a cut
	f.age(audit.ServerChain, 5, 800)
	n := f.count(`SELECT count(*) FROM audit_log WHERE chain = 'server'`)
	if err := k.Run(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := f.count(`SELECT count(*) FROM audit_log WHERE chain = 'server'`); got != n || anchor(audit.ServerChain).Seq != 2 {
		t.Fatalf("the server's audit log cut twice a day: %d entries, %d before", got, n)
	}

	// A cut is judged by the period in force when it was cut: a state keeping the log whole since doesn't change it
	f.state(f.acme, 3, 0)
	for chain, want := range map[string]int{audit.ServerChain: 730, audit.CompanyChain(f.acme): 730} {
		_, a, err := audit.Read(ctx, f.s, store.System, chain)
		if err != nil || a == nil {
			t.Fatalf("%s: %v %v", chain, a, err)
		}
		if got, err := retention.CutKeep(ctx, f.s, chain, a); err != nil || got != want {
			t.Errorf("the period of %s's cut: %d %v, want %d", chain, got, err, want)
		}
	}

	// What Acme's administrators see
	set, err := retention.Company(ctx, f.s, f.admin, f.acme, 90)
	if err != nil || set.AuditKeep != 0 || set.AuditAnchor == nil || set.AuditAnchor.Seq != 2 {
		t.Fatalf("Acme's settings: %+v %v", set, err)
	}
}

// A state kept while the keeper would cut (its transaction holding the company's row, as SubmitState does): the cut
// waits for it and is made with its period, so that the cut is judged by the period it was made with (CutKeep), not
// a lasting false "broken" (a cut with the old period judged by the new one).
func TestAuditCutWhileStateKept(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.state(f.acme, 1, 730)
	chain := audit.CompanyChain(f.acme)
	f.entries(chain, f.acme, 3)
	f.age(chain, 2, 800)
	// A state keeping the log whole, being kept
	tx, err := f.s.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := store.SetWho(ctx, tx, store.System); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM companies WHERE id = $1 FOR NO KEY UPDATE`, f.acme); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, stateRow, f.stateArgs(f.acme, 2, 0)...); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- (&retention.Keeper{Store: f.s, LokiKeep: 90}).Run(ctx, time.Now()) }()
	select {
	case err := <-done:
		t.Fatalf("the keeper didn't wait for the state being kept: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var a *audit.Anchor
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		a, err = audit.AnchorOf(ctx, tx, chain)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	keep, err := retention.CutKeep(ctx, f.s, chain, a)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.Judge(a, nil, time.Time{}, keep); err != nil || a != nil {
		t.Fatalf("cut while a state keeping the log whole was being kept: %v, %v", a, err)
	}
}
