package sso_test

import (
	"context"
	"errors"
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

const redirect = "https://wm.example.com/signin/sso/callback"

// signIn runs a sign-in: started for the e-mail (or the connection), the provider giving these claims, finished.
func signIn(t *testing.T, e *env, p *ssotest.Provider, email, connection string, claims map[string]any, now time.Time) (sso.Result, error) {
	t.Helper()
	st, err := sso.Start(context.Background(), e.s, p.Client(), email, connection, redirect, false, now)
	if err != nil {
		return sso.Result{}, err
	}
	cb, _ := url.Parse(p.Authorize(t, st.URL, claims))
	if cb.Query().Get("state") != st.State {
		t.Fatalf("the state: %s", cb)
	}
	return sso.Finish(context.Background(), e.s, p.Client(), st.State, cb.Query().Get("code"), redirect, now)
}

func (e *env) membership(account, company string) (role string, byConn bool, rights string) {
	e.t.Helper()
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(context.Background(), `SELECT m.role, m.sso_connection IS NOT NULL, coalesce(array_to_string(r.groups, ',') || '/' ||
		                                                 array_to_string(r.rights, ','), '')
		                                          FROM memberships m LEFT JOIN member_rights r USING (account_id, company_id)
		                                          WHERE m.account_id = $1 AND m.company_id = $2`, account, company).Scan(&role, &byConn, &rights)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), sql, args...); return err }); err != nil {
		e.t.Fatal(err)
	}
}

// A company's connection signs in: an account made at the first sign-in (no password), its role from its groups and
// set again at each; a membership set by hand stays; an account left with no role goes; each sign-in in the server's
// audit log and the company's.
func TestSignIn(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	p := ssotest.New(t, "wmanager", "s3cret")
	f := sso.Form{Name: "IdP", Issuer: p.Issuer, ClientID: "wmanager", ClientSecret: "s3cret", MFAAmr: []string{"mfa"},
		Mapping: []sso.Rule{{Group: "wm-admins", Role: sso.RoleAdmin}, {Group: "helpdesk", Role: sso.RolePerson, Units: []string{"office"},
			Rights: []string{"data"}}}}
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, e, p, "anna@acme.example", "", nil, now); !errors.Is(err, sso.ErrNoDomain) {
		t.Fatalf("no domain yet: %v", err)
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, e, p, "anna@acme.example", "", nil, now); !errors.Is(err, sso.ErrNoDomain) {
		t.Fatalf("a domain not approved: %v", err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	anna := map[string]any{"sub": "s-anna", "email": "Anna@Acme.Example", "email_verified": true, "name": "Anna", "groups": []string{"wm-admins"},
		"amr": []string{"pwd", "mfa"}}
	res, err := signIn(t, e, p, "anna@acme.example", "", anna, now)
	if err != nil || !res.Proven || res.AccountID == "" {
		t.Fatalf("the first sign-in: %+v %v", res, err)
	}
	if role, byConn, _ := e.membership(res.AccountID, e.acme); role != sso.RoleAdmin || !byConn {
		t.Fatalf("the role: %q %v", role, byConn)
	}
	if p.LastAuth.Get("login_hint") != "anna@acme.example" || p.LastAuth.Get("prompt") != "" {
		t.Fatalf("the authorization request: %v", p.LastAuth)
	}
	// Its company closed (v1.3, requirement 26c): a sign-in under way refused at its end, a new one at its start
	st, err := sso.Start(ctx, e.s, p.Client(), "anna@acme.example", "", redirect, false, now)
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := url.Parse(p.Authorize(t, st.URL, anna))
	e.exec(`UPDATE companies SET removal_announced_at = now(), removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1`, e.acme)
	e.exec(`UPDATE companies SET closed_at = now() WHERE id = $1`, e.acme)
	if _, err := sso.Finish(ctx, e.s, p.Client(), st.State, cb.Query().Get("code"), redirect, now); !errors.Is(err, sso.ErrClosed) {
		t.Fatalf("a sign-in under way, its company closed: %v", err)
	}
	if _, err := sso.Start(ctx, e.s, p.Client(), "anna@acme.example", "", redirect, false, now); !errors.Is(err, sso.ErrClosed) {
		t.Fatalf("a sign-in, its company closed: %v", err)
	}
	e.exec(`UPDATE companies SET closed_at = NULL, removal_announced_at = NULL, removal_close_on = NULL WHERE id = $1`, e.acme)
	// Again, another group: the role set again; the second factor not proven by the amr
	anna["groups"], anna["amr"] = []string{"helpdesk", "other"}, []string{"pwd"}
	res2, err := signIn(t, e, p, "anna@acme.example", "", anna, now)
	if err != nil || res2.AccountID != res.AccountID || res2.Proven {
		t.Fatalf("again: %+v %v", res2, err)
	}
	if role, _, rights := e.membership(res.AccountID, e.acme); role != sso.RolePerson || rights != "office/data" {
		t.Fatalf("the role again: %q %q", role, rights)
	}
	// Set by hand since (the owner, on the server's page): it stays whatever the groups
	if err := accounts.AddMember(ctx, e.s, accounts.Actor{AccountID: e.owner}, e.acme, res.AccountID, sso.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	anna["groups"] = []string{}
	if _, err := signIn(t, e, p, "anna@acme.example", "", anna, now); err != nil {
		t.Fatalf("a membership by hand: %v", err)
	}
	if role, byConn, _ := e.membership(res.AccountID, e.acme); role != sso.RoleAdmin || byConn {
		t.Fatalf("by hand: %q %v", role, byConn)
	}
	// The mapping's again, then no group: the role taken, the account gone
	e.exec(`UPDATE memberships SET sso_connection = (SELECT id FROM sso_connections WHERE company_id = $2) WHERE account_id = $1`, res.AccountID, e.acme)
	if _, err := signIn(t, e, p, "anna@acme.example", "", anna, now); !errors.Is(err, sso.ErrNoRole) {
		t.Fatalf("no role left: %v", err)
	}
	var n int
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM accounts WHERE id = $1`, res.AccountID).Scan(&n)
	}); err != nil || n != 0 {
		t.Fatalf("the account left with no role: %d %v", n, err)
	}
	es := entries(t, e.s, audit.CompanyChain(e.acme))
	if !strings.HasPrefix(es[len(es)-1], "sso.signin") || !strings.Contains(es[len(es)-1], `"removed":true`) ||
		!strings.Contains(es[len(es)-1], `"taken":true`) || !strings.Contains(es[len(es)-1], `"email":"anna@acme.example"`) {
		t.Fatalf("the company's audit log: %s", es[len(es)-1]) // a role taken: the member's e-mail kept (v1.3)
	}

	// A disabled account: refused, not changed nor removed; in the audit log
	anna["groups"] = []string{"wm-admins"}
	res, err = signIn(t, e, p, "anna@acme.example", "", anna, now)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE accounts SET disabled = true WHERE id = $1`, res.AccountID)
	anna["groups"] = []string{}
	if _, err := signIn(t, e, p, "anna@acme.example", "", anna, now); !errors.Is(err, sso.ErrDisabled) {
		t.Fatalf("a disabled account: %v", err)
	}
	if role, _, _ := e.membership(res.AccountID, e.acme); role != sso.RoleAdmin {
		t.Fatalf("a disabled account's role: %q", role)
	}
	if es := entries(t, e.s, audit.CompanyChain(e.acme)); !strings.HasPrefix(es[len(es)-1], "sso.refused") {
		t.Fatalf("the refusal's audit: %s", es[len(es)-1])
	}
	// An e-mail that isn't one; a name's controls and bidi left out
	if _, err := signIn(t, e, p, "x@acme.example", "", map[string]any{"sub": "s-q", "email": "two words@acme.example", "groups": []string{"wm-admins"}},
		now); !errors.Is(err, sso.ErrEmail) {
		t.Fatalf("an e-mail that isn't one: %v", err)
	}
	cres, err := signIn(t, e, p, "carl@acme.example", "", map[string]any{"sub": "s-c", "email": "carl@acme.example", "name": "Carl\u202e\nX\a",
		"groups": []string{"wm-admins"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	var cname string
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT name FROM accounts WHERE id = $1`, cres.AccountID).Scan(&cname)
	}); err != nil || cname != "CarlX" {
		t.Fatalf("the name: %q %v", cname, err)
	}

	// Refused: no role for a new account; an e-mail an account has; an e-mail outside the domains, or not verified;
	// the groups not given, or left out; the provider's nonce or the client's secret wrong
	for name, c := range map[string]map[string]any{
		"no role":        {"sub": "s-x", "email": "x@acme.example", "groups": []string{"nobody"}},
		"not verified":   {"sub": "s-y", "email": "y@acme.example", "email_verified": false, "groups": []string{"wm-admins"}},
		"another domain": {"sub": "s-z", "email": "z@other.example", "groups": []string{"wm-admins"}},
		"no groups":      {"sub": "s-g", "email": "g@acme.example"},
		"too many": {"sub": "s-h", "email": "h@acme.example", "groups": []string{"wm-admins"}, "_claim_names": map[string]string{"groups": "src1"},
			"_claim_sources": map[string]any{"src1": map[string]string{"endpoint": "https://graph.example/v1.0/users/x/getMemberObjects"}}}, // Entra ID's overage
		"a nonce": {"sub": "s-n", "email": "n@acme.example", "groups": []string{"wm-admins"}, "nonce": "other"},
	} {
		want := map[string]error{"no role": sso.ErrNoRole, "not verified": sso.ErrEmail, "another domain": sso.ErrEmail, "no groups": sso.ErrGroups,
			"too many": sso.ErrGroups, "a nonce": sso.ErrProvider}[name]
		if _, err := signIn(t, e, p, "x@acme.example", "", c, now); !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.exec(`INSERT INTO accounts (email, password_hash) VALUES ('bob@acme.example', 'x')`)
	if _, err := signIn(t, e, p, "bob@acme.example", "", map[string]any{"sub": "s-bob", "email": "bob@acme.example",
		"groups": []string{"wm-admins"}}, now); !errors.Is(err, sso.ErrAccountExists) {
		t.Fatalf("an account of the e-mail: %v", err)
	}
	// The connection removed and made again (its domain approved again): the account linked again, not refused
	e.exec(`INSERT INTO sessions (token_hash, account_id, stage, created_at, last_seen, expires_at, sso_connection)
	        SELECT '\x01', $1, 'full', now(), now(), now() + interval '1 hour', sso_connection FROM accounts WHERE id = $1`, cres.AccountID)
	if err := sso.Remove(ctx, e.s, e.admin, e.acme, time.Now()); err != nil {
		t.Fatal(err)
	}
	var sessions int
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE account_id = $1`, cres.AccountID).Scan(&sessions)
	}); err != nil || sessions != 0 {
		t.Fatalf("its sessions after the connection removed: %d %v", sessions, err)
	}
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	again, err := signIn(t, e, p, "carl@acme.example", "", map[string]any{"sub": "s-c", "email": "carl@acme.example", "groups": []string{"wm-admins"}}, now)
	if err != nil || again.AccountID != cres.AccountID {
		t.Fatalf("linked again: %+v %v (was %s)", again, err, cres.AccountID)
	}
	p.Secret = "wrong"
	if _, err := signIn(t, e, p, "x@acme.example", "", map[string]any{"sub": "s-w", "email": "w@acme.example", "groups": []string{"wm-admins"}},
		now); !errors.Is(err, sso.ErrProvider) {
		t.Fatalf("the secret: %v", err)
	}
	p.Secret = "s3cret"

	// A token without auth_time: the time of the provider's sign-in not known (zero: never fresh), not the token's iat
	if res, err := signIn(t, e, p, "carl@acme.example", "", map[string]any{"sub": "s-c", "email": "carl@acme.example",
		"groups": []string{"wm-admins"}, "auth_time": nil}, now); err != nil || !res.AuthTime.IsZero() {
		t.Fatalf("no auth_time: %+v %v", res, err)
	}
	// One ahead of the panel's clock: taken as now, so it isn't fresh for longer
	if res, err := signIn(t, e, p, "carl@acme.example", "", map[string]any{"sub": "s-c", "email": "carl@acme.example",
		"groups": []string{"wm-admins"}, "auth_time": now.Add(time.Hour).Unix()}, now); err != nil || !res.AuthTime.Equal(now) {
		t.Fatalf("auth_time ahead: %+v %v", res, err)
	}

	// Another issuer ends the sessions of the accounts the old one signed in, their wmanager-sign tokens and a code
	// still waiting (it would become a token)
	e.exec(`INSERT INTO sign_codes (code_hash, account_id, expires_at) VALUES ('\x02', $1, now() + interval '5 minutes')`, cres.AccountID)
	e.exec(`INSERT INTO sign_tokens (token_hash, account_id, created_at, expires_at) VALUES ('\x03', $1, now(), now() + interval '1 day')`,
		cres.AccountID)
	p2 := ssotest.New(t, "wmanager", "s3cret")
	f2 := f
	f2.Issuer = p2.Issuer
	if err := sso.Set(ctx, e.s, p2.Client(), e.admin, e.acme, f2, now); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM sign_codes WHERE account_id = $1) + (SELECT count(*) FROM sign_tokens WHERE account_id = $1)`,
			cres.AccountID).Scan(&left)
	}); err != nil || left != 0 {
		t.Fatalf("wmanager-sign's codes and tokens after another issuer: %d %v", left, err)
	}

	// The connection removed and made again once more, the account disabled meanwhile: refused before anything changes
	// (its connection and the provider's identity not set)
	e.exec(`UPDATE accounts SET disabled = true WHERE id = $1`, cres.AccountID)
	if err := sso.Remove(ctx, e.s, e.admin, e.acme, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, e, p, "carl@acme.example", "", map[string]any{"sub": "s-c", "email": "carl@acme.example", "groups": []string{"wm-admins"}},
		now); !errors.Is(err, sso.ErrDisabled) {
		t.Fatalf("a disabled account linked again: %v", err)
	}
	var unset bool
	var identities int
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT a.sso_connection IS NULL, (SELECT count(*) FROM sso_identities WHERE account_id = a.id) FROM accounts a WHERE a.id = $1`,
			cres.AccountID).Scan(&unset, &identities)
	}); err != nil || !unset || identities != 0 {
		t.Fatalf("a disabled account changed: connection unset %v, identities %d, %v", unset, identities, err)
	}
}

// A sign-in's flow: one-shot, in its time; a fresh one's auth_time checked; the connection's issuer changed meanwhile
// refuses it; the connection's own link.
func TestSignInFlow(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	p := ssotest.New(t, "wmanager", "s3cret")
	f := sso.Form{Name: "IdP", Issuer: p.Issuer, ClientID: "wmanager", ClientSecret: "s3cret", Mapping: []sso.Rule{{Group: "g", Role: sso.RoleAdmin}}}
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	conn, _, _ := sso.Get(ctx, e.s, e.admin, e.acme)
	if _, err := sso.Start(ctx, e.s, p.Client(), "", conn.ID, redirect, false, now); !errors.Is(err, sso.ErrNoDomain) {
		t.Fatalf("a connection's link without an approved domain: %v", err)
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	c := map[string]any{"sub": "s1", "email": "a@acme.example", "groups": []string{"g"}}
	st, err := sso.Start(ctx, e.s, p.Client(), "a@acme.example", "", redirect, false, now)
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := url.Parse(p.Authorize(t, st.URL, c))
	if _, err := sso.Finish(ctx, e.s, p.Client(), st.State, cb.Query().Get("code"), redirect, now.Add(sso.FlowLife+time.Minute)); !errors.Is(err, sso.ErrFlow) {
		t.Fatalf("past its time: %v", err)
	}
	if _, err := sso.Finish(ctx, e.s, p.Client(), st.State, cb.Query().Get("code"), redirect, now); !errors.Is(err, sso.ErrFlow) {
		t.Fatalf("twice: %v", err)
	}
	// Fresh: an auth_time before the request refused, one after taken; prompt=login and max_age asked
	st, err = sso.Start(ctx, e.s, p.Client(), "", conn.ID, redirect, true, now)
	if err != nil {
		t.Fatal(err)
	}
	old := map[string]any{"sub": "s1", "email": "a@acme.example", "groups": []string{"g"}, "auth_time": now.Add(-time.Hour).Unix()}
	cb, _ = url.Parse(p.Authorize(t, st.URL, old))
	if p.LastAuth.Get("prompt") != "login" || p.LastAuth.Get("max_age") != "0" {
		t.Fatalf("a fresh sign-in's request: %v", p.LastAuth)
	}
	if _, err := sso.Finish(ctx, e.s, p.Client(), st.State, cb.Query().Get("code"), redirect, now); !errors.Is(err, sso.ErrNotFresh) {
		t.Fatalf("not fresh: %v", err)
	}
	// Another issuer set while a sign-in was under way: refused
	p2 := ssotest.New(t, "wmanager", "s3cret")
	st, err = sso.Start(ctx, e.s, p.Client(), "a@acme.example", "", redirect, false, now)
	if err != nil {
		t.Fatal(err)
	}
	f.Issuer = p2.Issuer
	if err := sso.Set(ctx, e.s, p2.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	cb, _ = url.Parse(p.Authorize(t, st.URL, c))
	if _, err := sso.Finish(ctx, e.s, p.Client(), st.State, cb.Query().Get("code"), redirect, now); !errors.Is(err, sso.ErrConnectionGone) {
		t.Fatalf("another issuer: %v", err)
	}
}

// The owner's connection: its groups give roles in the companies its rules name, each in its audit log; an account
// of a company's connection is that company's only.
func TestOwnerSignIn(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	p := ssotest.New(t, "msp", "s")
	f := sso.Form{Name: "MSP", Issuer: p.Issuer, ClientID: "msp", ClientSecret: "s", MFAAmr: []string{"mfa"},
		Mapping: []sso.Rule{{Group: "team", Company: e.acme, Role: sso.RoleAdmin}, {Group: "team", Company: e.other, Role: sso.RolePerson,
			Units: []string{"office"}, Rights: []string{"data", "actions"}}}}
	if err := sso.Set(ctx, e.s, p.Client(), e.owner, "", f, now); err != nil {
		t.Fatal(err)
	}
	if err := sso.AskDomain(ctx, e.s, e.owner, "", "msp.example", now); err != nil {
		t.Fatal(err)
	}
	res, err := signIn(t, e, p, "tom@msp.example", "", map[string]any{"sub": "t", "email": "tom@msp.example", "groups": []string{"team"},
		"amr": []string{"mfa"}}, now)
	if err != nil || !res.Proven {
		t.Fatalf("the owner's team: %+v %v", res, err)
	}
	if role, _, _ := e.membership(res.AccountID, e.acme); role != sso.RoleAdmin {
		t.Fatalf("in Acme: %q", role)
	}
	if role, _, rights := e.membership(res.AccountID, e.other); role != sso.RolePerson || rights != "office/actions,data" {
		t.Fatalf("in Other: %q %q", role, rights)
	}
	for _, c := range []string{e.acme, e.other} {
		if es := entries(t, e.s, audit.CompanyChain(c)); !strings.HasPrefix(es[len(es)-1], "sso.signin") {
			t.Fatalf("the audit log of %s: %v", c, es[len(es)-1])
		}
	}
	// Acme closed (v1.3, requirement 26c), its rules dropped: its membership stays as it was, nothing in its audit log;
	// opened again, taken at the next sign-in
	e.exec(`UPDATE companies SET removal_announced_at = now(), removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1`, e.acme)
	e.exec(`UPDATE companies SET closed_at = now() WHERE id = $1`, e.acme)
	f.ClientSecret, f.Mapping = "", f.Mapping[1:]
	if err := sso.Set(ctx, e.s, p.Client(), e.owner, "", f, now); err != nil {
		t.Fatal(err)
	}
	was := len(entries(t, e.s, audit.CompanyChain(e.acme)))
	if _, err := signIn(t, e, p, "tom@msp.example", "", map[string]any{"sub": "t", "email": "tom@msp.example", "groups": []string{"team"},
		"amr": []string{"mfa"}}, now); err != nil {
		t.Fatal(err)
	}
	if role, _, _ := e.membership(res.AccountID, e.acme); role != sso.RoleAdmin || len(entries(t, e.s, audit.CompanyChain(e.acme))) != was {
		t.Fatalf("in Acme closed: %q", role)
	}
	e.exec(`UPDATE companies SET closed_at = NULL, removal_announced_at = NULL, removal_close_on = NULL WHERE id = $1`, e.acme)
	// Acme dropped from the rules: the role there taken at the next sign-in; Other's audit log gets Other's part only
	if err := sso.Set(ctx, e.s, p.Client(), e.owner, "", f, now); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, e, p, "tom@msp.example", "", map[string]any{"sub": "t", "email": "tom@msp.example", "groups": []string{"team"},
		"amr": []string{"mfa"}}, now); err != nil {
		t.Fatal(err)
	}
	if role, _, _ := e.membership(res.AccountID, e.acme); role != "" {
		t.Fatalf("in Acme after its rules went: %q", role)
	}
	es := entries(t, e.s, audit.CompanyChain(e.acme))
	if last := es[len(es)-1]; !strings.HasPrefix(last, "sso.signin") || !strings.Contains(last, `"taken":true`) {
		t.Fatalf("Acme's audit log: %s", last)
	}
	if last := entries(t, e.s, audit.CompanyChain(e.other)); strings.Contains(last[len(last)-1], e.acme) {
		t.Fatalf("Other's audit log names Acme: %s", last[len(last)-1])
	}
}

// A person's rules joined (decided 2026-12-31): each right over the units of the rules that give it only, so a rule
// giving "statistics" over one office and another "data" over two give "statistics" over the one.
func TestSignInRightsPerRule(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	p := ssotest.New(t, "wmanager", "s3cret")
	f := sso.Form{Name: "IdP", Issuer: p.Issuer, ClientID: "wmanager", ClientSecret: "s3cret", MFAAmr: []string{"mfa"},
		Mapping: []sso.Rule{{Group: "helpdesk", Role: sso.RolePerson, Units: []string{"office-a", "office-b"}, Rights: []string{"data"}},
			{Group: "managers-a", Role: sso.RolePerson, Units: []string{"office-a"}, Rights: []string{"statistics", "data"}}}}
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	anna := map[string]any{"sub": "s-anna", "email": "anna@acme.example", "email_verified": true, "name": "Anna",
		"groups": []string{"helpdesk", "managers-a"}, "amr": []string{"pwd", "mfa"}}
	res, err := signIn(t, e, p, "anna@acme.example", "", anna, now)
	if err != nil {
		t.Fatal(err)
	}
	rightGroups := func() string {
		t.Helper()
		var s string
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT right_groups::text FROM member_rights WHERE account_id = $1 AND company_id = $2`, res.AccountID, e.acme).Scan(&s)
		}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if _, _, rights := e.membership(res.AccountID, e.acme); rights != "office-a,office-b/data,statistics" {
		t.Fatalf("joined: %q", rights)
	}
	if got := rightGroups(); got != `{"data": ["office-a", "office-b"], "statistics": ["office-a"]}` {
		t.Fatalf("each right's units: %s", got)
	}
	// One group left: its rule's alone
	anna["groups"] = []string{"helpdesk"}
	if _, err := signIn(t, e, p, "anna@acme.example", "", anna, now); err != nil {
		t.Fatal(err)
	}
	if got := rightGroups(); got != `{"data": ["office-a", "office-b"]}` {
		t.Fatalf("one rule: %s", got)
	}
}
