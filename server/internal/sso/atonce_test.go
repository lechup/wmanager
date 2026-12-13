package sso_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/sso"
	"github.com/lechup/wmanager/server/internal/sso/ssotest"
	"github.com/lechup/wmanager/server/internal/store"
)

// TestAllowAll: the owner's consent at once (20c), for an approved domain's accounts or a company's members: as
// Allow's for each account there is to link then, none other.
func TestAllowAll(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	p := ssotest.New(t, "wmanager", "s3cret")
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, sso.Form{Name: "IdP", Issuer: p.Issuer, ClientID: "wmanager", ClientSecret: "s3cret",
		Mapping: []sso.Rule{{Group: "wm-admins", Role: sso.RoleAdmin}}}, now); err != nil {
		t.Fatal(err)
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	ann := e.local("ann@acme.example", e.acme)  // Acme's: the company's and the domain's
	e.local("bea@acme.example")                 // of no company: the domain's only
	e.local("cy@acme.example", e.acme, e.other) // another company's member too: not to a company's connection
	dan := e.local("dan@acme.example", e.acme)  // disabled
	fay := e.local("fay@acme.example", e.acme)  // kept for a provider that is down
	e.local("zed@else.example", e.acme)         // no approved domain
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE accounts SET disabled = true WHERE id = $1`, dan); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO sso_breakglass (company_id, account_id, set_at) VALUES ($1, $2, now())`, e.acme, fay)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	counts := func(domain, company sso.AtOnce) {
		t.Helper()
		ds, cs, err := sso.AtOnceCounts(ctx, e.s, e.owner, now)
		if err != nil || ds["acme.example"] != domain || cs[e.acme] != company || len(ds) > 1 || len(cs) > 1 {
			t.Fatalf("the counts: %v %v %v", ds, cs, err)
		}
	}
	counts(sso.AtOnce{Linkable: 2}, sso.AtOnce{Linkable: 1})

	// The owner's only; a domain or a company
	if _, _, err := sso.AllowAll(ctx, e.s, e.admin, sso.Scope{Company: e.acme}, now); !errors.Is(err, sso.ErrNotOwner) {
		t.Fatalf("an administrator's: %v", err)
	}
	if _, err := sso.WithdrawAll(ctx, e.s, e.admin, sso.Scope{Company: e.acme}, now); !errors.Is(err, sso.ErrNotOwner) {
		t.Fatalf("an administrator's withdrawal: %v", err)
	}
	if _, _, err := sso.AtOnceCounts(ctx, e.s, e.admin, now); !errors.Is(err, sso.ErrNotOwner) {
		t.Fatalf("an administrator's counts: %v", err)
	}
	for _, sc := range []sso.Scope{{}, {Domain: "acme.example", Company: e.acme}} {
		if _, _, err := sso.AllowAll(ctx, e.s, e.owner, sc, now); !errors.Is(err, sso.ErrScope) {
			t.Fatalf("a scope %+v: %v", sc, err)
		}
	}

	// A company's members: Ann; then the domain's: Ann (given again) and Bea
	if n, until, err := sso.AllowAll(ctx, e.s, e.owner, sso.Scope{Company: e.acme}, now); n != 1 || !until.Equal(now.Add(sso.ConsentLife)) || err != nil {
		t.Fatalf("the company's: %d %v %v", n, until, err)
	}
	counts(sso.AtOnce{Linkable: 2, Allowed: 1}, sso.AtOnce{Linkable: 1, Allowed: 1})
	if n, _, err := sso.AllowAll(ctx, e.s, e.owner, sso.Scope{Domain: " ACME.example"}, now); n != 2 || err != nil {
		t.Fatalf("the domain's: %d %v", n, err)
	}
	counts(sso.AtOnce{Linkable: 2, Allowed: 2}, sso.AtOnce{Linkable: 1, Allowed: 1})
	given := 0
	for _, l := range entries(t, e.s, audit.ServerChain) {
		if strings.HasPrefix(l, "sso.link.allow ") && strings.Contains(l, `"at_once":"`) {
			given++
		}
	}
	if given != 3 {
		t.Fatalf("the audit log: %d", given)
	}

	// Ann's next sign-in links hers; an account made since has no consent
	if res, err := signIn(t, e, p, "ann@acme.example", "", map[string]any{"sub": "s-ann", "email": "ann@acme.example", "groups": []string{}}, now); err != nil ||
		res.AccountID != ann || !res.Linked {
		t.Fatalf("Ann's: %+v %v", res, err)
	}
	e.local("gil@acme.example", e.acme)
	if _, err := signIn(t, e, p, "gil@acme.example", "", map[string]any{"sub": "s-gil", "email": "gil@acme.example", "groups": []string{"wm-admins"}}, now); !errors.Is(err, sso.ErrAccountExists) {
		t.Fatalf("an account made since: %v", err)
	}
	counts(sso.AtOnce{Linkable: 2, Allowed: 1}, sso.AtOnce{Linkable: 1}) // Bea and Gil, Bea's consent; Gil

	// None to an account of SSO's (Ann's, linked; her consent to be taken given one at a time stays as it is), nor to
	// the owner of the domain
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE accounts SET email = 'owner@acme.example' WHERE id = $1`, e.owner)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := sso.Allow(ctx, e.s, e.owner, ann, now); err != nil {
		t.Fatalf("Ann's to be taken: %v", err)
	}
	counts(sso.AtOnce{Linkable: 2, Allowed: 1}, sso.AtOnce{Linkable: 1})
	if n, _, err := sso.AllowAll(ctx, e.s, e.owner, sso.Scope{Domain: "acme.example"}, now); n != 2 || err != nil {
		t.Fatalf("the domain's again: %d %v", n, err)
	}
	atOnce := func(action, account string) int {
		n := 0
		for _, l := range entries(t, e.s, audit.ServerChain) {
			if strings.HasPrefix(l, action+" ") && strings.Contains(l, `"at_once":"`) && (account == "" || strings.Contains(l, `"account":"`+account+`"`)) {
				n++
			}
		}
		return n
	}
	if atOnce("sso.link.allow", ann) != 2 || atOnce("sso.link.allow", e.owner) != 0 { // Ann's before her link only (the company's, the domain's)
		t.Fatalf("Ann's or the owner's at once")
	}

	// Withdrawn at once: Bea's and Gil's, not Ann's; Bea's sign-in refused then
	if n, err := sso.WithdrawAll(ctx, e.s, e.owner, sso.Scope{Domain: "acme.example"}, now); n != 2 || err != nil {
		t.Fatalf("withdrawn: %d %v", n, err)
	}
	if atOnce("sso.link.withdraw", "") != 2 {
		t.Fatalf("the withdrawals in the audit log: %d", atOnce("sso.link.withdraw", ""))
	}
	if _, err := signIn(t, e, p, "bea@acme.example", "", map[string]any{"sub": "s-bea", "email": "bea@acme.example", "groups": []string{"wm-admins"}}, now); !errors.Is(err, sso.ErrAccountExists) {
		t.Fatalf("Bea's after the withdrawal: %v", err)
	}
	left := func() (n int) {
		t.Helper()
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM sso_link_consents`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := left(); n != 1 {
		t.Fatalf("consents left: %d", n)
	}

	// Past their time: neither counted nor withdrawn
	if n, _, err := sso.AllowAll(ctx, e.s, e.owner, sso.Scope{Company: e.acme}, now); n != 1 || err != nil {
		t.Fatalf("Gil's: %d %v", n, err)
	}
	later := now.Add(sso.ConsentLife + time.Minute)
	if ds, cs, err := sso.AtOnceCounts(ctx, e.s, e.owner, later); err != nil || ds["acme.example"].Allowed != 0 || cs[e.acme].Allowed != 0 {
		t.Fatalf("past their time: %v %v %v", ds, cs, err)
	}
	if n, err := sso.WithdrawAll(ctx, e.s, e.owner, sso.Scope{Company: e.acme}, later); n != 0 || err != nil {
		t.Fatalf("withdrawn past their time: %d %v", n, err)
	}
	if n := left(); n != 2 {
		t.Fatalf("consents left: %d", n)
	}
}

// TestAllowAllSignInLock: a consent (one, or at once) while a sign-in holds its connection and wants the account
// waits for it, not deadlocks: both lock the connection first.
func TestAllowAllSignInLock(t *testing.T) {
	for _, single := range []bool{false, true} {
		e := setup(t)
		ctx := context.Background()
		now := time.Now()
		p := ssotest.New(t, "wmanager", "s3cret")
		if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, sso.Form{Name: "IdP", Issuer: p.Issuer, ClientID: "wmanager", ClientSecret: "s3cret",
			Mapping: []sso.Rule{{Group: "wm-admins", Role: sso.RoleAdmin}}}, now); err != nil {
			t.Fatal(err)
		}
		if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
			t.Fatal(err)
		}
		if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
			t.Fatal(err)
		}
		bea := e.local("bea@acme.example")
		// A sign-in's locks: its connection, then the account of its e-mail
		tx, err := e.s.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.SetWho(ctx, tx, store.System); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM sso_connections WHERE company_id = $1 FOR UPDATE`, e.acme); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			if single {
				_, err := sso.Allow(ctx, e.s, e.owner, bea, now)
				done <- err
				return
			}
			_, _, err := sso.AllowAll(ctx, e.s, e.owner, sso.Scope{Domain: "acme.example"}, now)
			done <- err
		}()
		time.Sleep(700 * time.Millisecond) // the consent at its locks
		if _, err := tx.Exec(ctx, `SELECT id FROM accounts WHERE id = $1 FOR UPDATE`, bea); err != nil {
			t.Fatalf("the sign-in's account (single %v): %v", single, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("the consent (single %v): %v", single, err)
		}
	}
}
