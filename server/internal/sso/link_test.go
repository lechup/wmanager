package sso_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/sso"
	"github.com/lechup/wmanager/server/internal/sso/ssotest"
	"github.com/lechup/wmanager/server/internal/store"
)

// linkIn runs a link by the account: started, the provider giving these claims, finished.
func linkIn(t *testing.T, e *env, p *ssotest.Provider, accountID string, claims map[string]any, now time.Time) (sso.Result, error) {
	t.Helper()
	st, err := sso.StartLink(context.Background(), e.s, p.Client(), accountID, redirect, now)
	if err != nil {
		return sso.Result{}, err
	}
	cb, _ := url.Parse(p.Authorize(t, st.URL, claims))
	return sso.Finish(context.Background(), e.s, p.Client(), st.State, cb.Query().Get("code"), redirect, now)
}

func (e *env) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), sql, args...).Scan(&n)
	}); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// an account of the panel's own: a password, TOTP (two wrong codes, a lockout), a recovery code, a setup link, a
// session, a wmanager-sign code and token; a member of these companies, set by hand.
func (e *env) local(email string, companies ...string) string {
	e.t.Helper()
	var id string
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		ctx := context.Background()
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash, totp_secret, failed_codes, lockouts) VALUES ($1, 'x', '\x01', 2, 1) RETURNING id`, email).
			Scan(&id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO recovery_codes (account_id, code_hash) VALUES ($1, '\x01')`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO setup_links (token_hash, account_id, expires_at) VALUES (gen_random_uuid()::text::bytea, $1, now() + interval '1 day')`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sessions (token_hash, account_id, stage, created_at, last_seen, expires_at)
		                           VALUES (gen_random_uuid()::text::bytea, $1, 'full', now(), now(), now() + interval '1 hour')`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sign_codes (code_hash, account_id, expires_at) VALUES (gen_random_uuid()::text::bytea, $1, now() + interval '5 minutes')`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sign_tokens (token_hash, account_id, created_at, expires_at) VALUES (gen_random_uuid()::text::bytea, $1, now(), now() + interval '1 day')`, id); err != nil {
			return err
		}
		for _, c := range companies {
			if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'person')`, id, c); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// An account of the panel's own linked to SSO: by itself (signing in once through the connection of its e-mail's
// domain: the provider's e-mail its own, the provider's account no other's), or by the owner's consent (7 days, at its
// next sign-in); then only through the provider (its password, TOTP, recovery codes, setup links and sessions gone, its
// memberships set by hand kept). Neither the owner, nor an account kept for a provider that is down, nor an account of
// another company (a company's connection's) is linked; a link leaving no membership isn't made.
func TestLink(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	p := ssotest.New(t, "wmanager", "s3cret")
	f := sso.Form{Name: "IdP", Issuer: p.Issuer, ClientID: "wmanager", ClientSecret: "s3cret", MFAAmr: []string{"mfa"},
		Mapping: []sso.Rule{{Group: "wm-admins", Role: sso.RoleAdmin}}}
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	dora := e.local("dora@acme.example", e.acme)
	if id, _, err := sso.Linkable(ctx, e.s, dora); err != nil || id != "" {
		t.Fatalf("linkable before a domain approved: %q %v", id, err)
	}
	if _, err := linkIn(t, e, p, dora, nil, now); !errors.Is(err, sso.ErrNoDomain) {
		t.Fatalf("a link before a domain approved: %v", err)
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if id, name, err := sso.Linkable(ctx, e.s, dora); err != nil || id == "" || name != "IdP" {
		t.Fatalf("linkable: %q %q %v", id, name, err)
	}
	unchanged := func(who, id string) {
		t.Helper()
		if n := e.count(`SELECT count(*) FROM accounts WHERE id = $1 AND NOT sso AND password_hash = 'x' AND totp_secret IS NOT NULL`, id); n != 1 {
			t.Fatalf("%s changed", who)
		}
	}

	// The provider's e-mail another's; the provider's account another account's already
	if _, err := linkIn(t, e, p, dora, map[string]any{"sub": "s-dora", "email": "dorota@acme.example", "groups": []string{}}, now); !errors.Is(err, sso.ErrLinkEmail) {
		t.Fatalf("another e-mail: %v", err)
	}
	if es := entries(t, e.s, audit.CompanyChain(e.acme)); !strings.HasPrefix(es[len(es)-1], "sso.refused") {
		t.Fatalf("the refusal not in the audit log: %s", es[len(es)-1])
	}
	// The link made afresh at the provider
	if p.LastAuth.Get("prompt") != "login" || p.LastAuth.Get("max_age") != "0" {
		t.Fatalf("a link not made afresh: %v", p.LastAuth)
	}
	gus, err := signIn(t, e, p, "gus@acme.example", "", map[string]any{"sub": "s-gus", "email": "gus@acme.example", "groups": []string{"wm-admins"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := linkIn(t, e, p, dora, map[string]any{"sub": "s-gus", "email": "dora@acme.example", "groups": []string{}}, now); !errors.Is(err, sso.ErrLinkTaken) {
		t.Fatalf("another account's provider account: %v", err)
	}
	unchanged("Dora", dora)
	// Neither an SSO account, the owner, nor an account kept for a provider that is down
	e.exec(`UPDATE accounts SET email = 'boss@acme.example' WHERE id = $1`, e.owner)
	fay := e.local("fay@acme.example", e.acme)
	e.exec(`INSERT INTO sso_breakglass (company_id, account_id, set_at, set_by) VALUES ($1, $2, now(), $3)`, e.acme, fay, e.owner)
	for who, id := range map[string]string{"an SSO account": gus.AccountID, "the owner": e.owner, "an account kept": fay} {
		if _, err := linkIn(t, e, p, id, nil, now); !errors.Is(err, sso.ErrLinkAccount) {
			t.Errorf("%s: %v", who, err)
		}
		if l, _, err := sso.Linkable(ctx, e.s, id); err != nil || l != "" {
			t.Errorf("%s linkable: %q %v", who, l, err)
		}
	}
	// A member of another company too: not of Acme's connection
	erin := e.local("erin@acme.example", e.acme, e.other)
	if l, _, err := sso.Linkable(ctx, e.s, erin); err != nil || l != "" {
		t.Fatalf("a member of another company offered a link: %q %v", l, err)
	}
	if _, err := sso.Allow(ctx, e.s, e.owner, erin, now); !errors.Is(err, sso.ErrLinkOther) {
		t.Fatalf("a consent for a member of another company: %v", err)
	}
	if _, err := linkIn(t, e, p, erin, map[string]any{"sub": "s-erin", "email": "erin@acme.example", "groups": []string{}}, now); !errors.Is(err, sso.ErrLinkOther) {
		t.Fatalf("a member of another company: %v", err)
	}
	unchanged("Erin", erin)
	// A member of none, the mapping giving none: not linked (an account of SSO's with none goes)
	hal := e.local("hal@acme.example")
	if _, err := linkIn(t, e, p, hal, map[string]any{"sub": "s-hal", "email": "hal@acme.example", "groups": []string{}}, now); !errors.Is(err, sso.ErrNoRole) {
		t.Fatalf("no membership: %v", err)
	}
	unchanged("Hal", hal)

	// Dora links hers: the provider's account hers, only SSO from now; her membership by hand kept
	res, err := linkIn(t, e, p, dora, map[string]any{"sub": "s-dora", "email": "Dora@acme.example", "groups": []string{}, "amr": []string{"mfa"}}, now)
	if err != nil || res.AccountID != dora || !res.Linked || !res.Proven {
		t.Fatalf("linked: %+v %v", res, err)
	}
	if n := e.count(`SELECT count(*) FROM accounts WHERE id = $1 AND sso AND sso_connection IS NOT NULL AND password_hash IS NULL AND totp_secret IS NULL
	                 AND failed_codes = 0 AND lockouts = 0`, dora); n != 1 {
		t.Fatal("Dora's account not linked")
	}
	for _, table := range []string{"recovery_codes", "setup_links", "sessions", "sign_codes", "sign_tokens"} {
		if n := e.count(`SELECT count(*) FROM `+table+` WHERE account_id = $1`, dora); n != 0 {
			t.Errorf("%s left: %d", table, n)
		}
	}
	if role, byConn, _ := e.membership(dora, e.acme); role != sso.RolePerson || byConn {
		t.Fatalf("her membership: %q %v", role, byConn)
	}
	for _, chain := range []string{audit.ServerChain, audit.CompanyChain(e.acme)} {
		if es := strings.Join(entries(t, e.s, chain), "\n"); !strings.Contains(es, `sso.link {`) || !strings.Contains(es, `"by":"account"`) {
			t.Fatalf("%s: %s", chain, es)
		}
	}
	if again, err := signIn(t, e, p, "dora@acme.example", "", map[string]any{"sub": "s-dora", "email": "dora@acme.example", "groups": []string{}}, now); err != nil ||
		again.AccountID != dora || again.Linked {
		t.Fatalf("her next sign-in: %+v %v", again, err)
	}
	if _, err := sso.StartLink(ctx, e.s, p.Client(), dora, redirect, now); !errors.Is(err, sso.ErrLinkAccount) {
		t.Fatalf("linked again: %v", err)
	}

	// The owner's consent: Ivy's next sign-in links hers, for 7 days
	ivy := e.local("ivy@acme.example", e.acme)
	claims := map[string]any{"sub": "s-ivy", "email": "ivy@acme.example", "groups": []string{}}
	if _, err := signIn(t, e, p, "ivy@acme.example", "", claims, now); !errors.Is(err, sso.ErrAccountExists) {
		t.Fatalf("without a consent: %v", err)
	}
	if _, err := sso.Allow(ctx, e.s, e.admin, ivy, now); !errors.Is(err, sso.ErrNotOwner) {
		t.Fatalf("a company's administrator: %v", err)
	}
	for who, id := range map[string]string{"the owner": e.owner, "an account kept": fay} {
		if _, err := sso.Allow(ctx, e.s, e.owner, id, now); !errors.Is(err, sso.ErrLinkAccount) {
			t.Errorf("a consent for %s: %v", who, err)
		}
	}
	// An employee's account of a passkey alone (v1.5, part 44d-2): no consent, no link, nor a sign-in taking it with
	// one written in
	before, _, err := sso.AtOnceCounts(ctx, e.s, e.owner, now)
	if err != nil {
		t.Fatal(err)
	}
	var pia string
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO accounts (email, name, passkey_only) VALUES ('pia@acme.example', 'Pia', true) RETURNING id::text`).Scan(&pia)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := sso.Allow(ctx, e.s, e.owner, pia, now); !errors.Is(err, sso.ErrLinkAccount) {
		t.Fatalf("a consent for a passkey alone: %v", err)
	}
	if _, err := sso.StartLink(ctx, e.s, p.Client(), pia, redirect, now); !errors.Is(err, sso.ErrLinkAccount) {
		t.Fatalf("a link of a passkey alone: %v", err)
	}
	if id, _, err := sso.Linkable(ctx, e.s, pia); err != nil || id != "" {
		t.Fatalf("a passkey alone linkable: %q %v", id, err)
	}
	if after, _, err := sso.AtOnceCounts(ctx, e.s, e.owner, now); err != nil || after["acme.example"] != before["acme.example"] {
		t.Fatalf("to link at once: %v → %v %v", before, after, err)
	}
	e.exec(`INSERT INTO sso_link_consents (account_id, connection_id, issuer, given_by, given_at, expires_at)
	        SELECT $1, c.id, c.issuer, $2, now(), now() + interval '1 day' FROM sso_connections c WHERE c.company_id = $3`, pia, e.owner, e.acme)
	if _, err := signIn(t, e, p, "pia@acme.example", "", map[string]any{"sub": "s-pia", "email": "pia@acme.example", "groups": []string{"wm-admins"}}, now); !errors.Is(err, sso.ErrAccountExists) {
		t.Fatalf("a sign-in of a passkey alone's e-mail: %v", err)
	}
	// Its refusal in the company's log (every member's) without its e-mail; the server's has it
	var inCompany, inServer int
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE chain = $1 AND convert_from(entry, 'UTF8') LIKE '%"employee_account":true%'),
		                                count(*) FILTER (WHERE chain = 'server')
		                           FROM audit_log WHERE convert_from(entry, 'UTF8') LIKE '%"sso.refused"%' AND convert_from(entry, 'UTF8') LIKE '%pia@acme.example%'
		                              OR chain = $1 AND convert_from(entry, 'UTF8') LIKE '%"sso.refused"%' AND convert_from(entry, 'UTF8') LIKE '%"employee_account":true%'`,
			"company:"+e.acme).Scan(&inCompany, &inServer)
	}); err != nil || inCompany != 1 || inServer != 1 {
		t.Fatalf("the refusal's entries: %d %d %v", inCompany, inServer, err)
	}
	e.exec(`DELETE FROM accounts WHERE id = $1`, pia)
	// An account of SSO's of this connection: a consent lets another of the provider's accounts take it (samlsignin_test)
	if _, err := sso.Allow(ctx, e.s, e.owner, dora, now); err != nil {
		t.Fatalf("a consent for an SSO account: %v", err)
	}
	if err := sso.Withdraw(ctx, e.s, e.owner, dora); err != nil {
		t.Fatal(err)
	}
	if _, err := sso.Allow(ctx, e.s, e.owner, e.person, now); !errors.Is(err, sso.ErrNoDomain) {
		t.Fatalf("a consent with no connection: %v", err)
	}
	// A character folding into ASCII (the Kelvin sign) passes for no e-mail
	if _, err := signIn(t, e, p, "ivy@acme.example", "", map[string]any{"sub": "s-k", "email": "\u212Aate@acme.example", "groups": []string{"wm-admins"}},
		now); !errors.Is(err, sso.ErrEmail) {
		t.Fatalf("the Kelvin sign: %v", err)
	}
	until, err := sso.Allow(ctx, e.s, e.owner, ivy, now)
	if err != nil || !until.Equal(now.Add(sso.ConsentLife)) {
		t.Fatalf("the consent: %v %v", until, err)
	}
	if es := strings.Join(entries(t, e.s, audit.ServerChain), "\n"); !strings.Contains(es, `sso.link.allow {`) {
		t.Fatalf("the consent's entry: %s", es)
	}
	later := now.Add(sso.ConsentLife + time.Minute)
	p.Now = func() time.Time { return later }
	if _, err := signIn(t, e, p, "ivy@acme.example", "", claims, later); !errors.Is(err, sso.ErrAccountExists) {
		t.Fatalf("a consent past its time: %v", err)
	}
	unchanged("Ivy", ivy)
	p.Now = func() time.Time { return now }
	if _, err := sso.Allow(ctx, e.s, e.owner, ivy, now); err != nil {
		t.Fatal(err)
	}
	// Not by another account's link flow (Hal's, through Ivy's e-mail): the consent stays Ivy's, unused
	if _, err := linkIn(t, e, p, hal, map[string]any{"sub": "s-ivy", "email": "ivy@acme.example", "groups": []string{}}, now); !errors.Is(err, sso.ErrLinkEmail) {
		t.Fatalf("another account's link through Ivy's e-mail: %v", err)
	}
	unchanged("Ivy", ivy)
	unchanged("Hal", hal)
	// Not when the connection's provider changed since, nor given by an account no longer the owner, nor for an account
	// disabled
	for name, change := range map[string][2]string{
		"another provider":   {`UPDATE sso_link_consents SET issuer = 'https://old.example' WHERE account_id = $1`, `UPDATE sso_link_consents SET issuer = (SELECT issuer FROM sso_connections WHERE id = connection_id) WHERE account_id = $1`},
		"not the owner's":    {`UPDATE sso_link_consents SET given_by = '` + e.admin + `' WHERE account_id = $1`, `UPDATE sso_link_consents SET given_by = '` + e.owner + `' WHERE account_id = $1`},
		"a disabled account": {`UPDATE accounts SET disabled = true WHERE id = $1`, `UPDATE accounts SET disabled = false WHERE id = $1`},
	} {
		e.exec(change[0], ivy)
		if _, err := signIn(t, e, p, "ivy@acme.example", "", claims, now); !errors.Is(err, sso.ErrAccountExists) {
			t.Errorf("%s: %v", name, err)
		}
		e.exec(change[1], ivy)
	}
	unchanged("Ivy", ivy)
	// Withdrawn: gone (only by the owner), in the audit log; given again
	if err := sso.Withdraw(ctx, e.s, e.admin, ivy); !errors.Is(err, sso.ErrNotOwner) {
		t.Fatalf("withdrawn by an administrator: %v", err)
	}
	if err := sso.Withdraw(ctx, e.s, e.owner, ivy); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, e, p, "ivy@acme.example", "", claims, now); !errors.Is(err, sso.ErrAccountExists) {
		t.Fatalf("a consent withdrawn: %v", err)
	}
	if es := strings.Join(entries(t, e.s, audit.ServerChain), "\n"); !strings.Contains(es, `sso.link.withdraw {`) {
		t.Fatalf("the withdrawal's entry: %s", es)
	}
	if _, err := sso.Allow(ctx, e.s, e.owner, ivy, now); err != nil {
		t.Fatal(err)
	}
	later = now.Add(time.Hour)
	p.Now = func() time.Time { return later }
	if res, err := signIn(t, e, p, "ivy@acme.example", "", claims, later); err != nil || res.AccountID != ivy || !res.Linked {
		t.Fatalf("linked by the consent: %+v %v", res, err)
	}
	if n := e.count(`SELECT count(*) FROM sso_link_consents WHERE account_id = $1`, ivy); n != 0 {
		t.Fatalf("the consent left: %d", n)
	}
	for _, chain := range []string{audit.ServerChain, audit.CompanyChain(e.acme)} {
		if es := strings.Join(entries(t, e.s, chain), "\n"); !strings.Contains(es, `"allowed_by":"`+e.owner+`"`) || !strings.Contains(es, `"by":"owner"`) {
			t.Fatalf("the consent's link in %s: %s", chain, es)
		}
	}
}

// A link and a membership added in another company at once: the membership waits for the link (the account locked),
// then is refused, an account of a company's connection being that company's only.
func TestLinkAddMember(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := ssotest.New(t, "wmanager", "s3cret")
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, sso.Form{Name: "IdP", Issuer: p.Issuer, ClientID: "wmanager", ClientSecret: "s3cret",
		Mapping: []sso.Rule{{Group: "wm-admins", Role: sso.RoleAdmin}}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	dora := e.local("dora@acme.example", e.acme)
	added := make(chan error, 1)
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// The link's own change, under the account's lock (as Finish holds it)
		if _, err := tx.Exec(ctx, `SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE`, dora); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET sso = true, sso_connection = (SELECT id FROM sso_connections WHERE company_id = $2) WHERE id = $1`,
			dora, e.acme); err != nil {
			return err
		}
		go func() {
			added <- accounts.AddMember(ctx, e.s, accounts.Actor{AccountID: e.owner}, e.other, dora, "person")
		}()
		select {
		case err := <-added:
			return fmt.Errorf("the membership didn't wait for the link: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-added; !errors.Is(err, accounts.ErrSSOAccount) {
		t.Fatalf("a membership in another company during the link: %v", err)
	}
}
