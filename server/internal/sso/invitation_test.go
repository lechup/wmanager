package sso_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/sso"
	"github.com/lechup/wmanager/server/internal/sso/ssotest"
	"github.com/lechup/wmanager/server/internal/store"
)

// An employee's invitation taken through the company's own SSO connection (v1.5, part 44d-3, decided 2027-01-01): a
// sign-in started at its page makes the account of SSO's of the invitation's e-mail though the provider's groups give
// it no role, when the invitation is still good and the provider's e-mail its; the account, accepting it, is bound,
// and kept with no membership while bound; another e-mail, an invitation gone, a domain the connection doesn't sign
// in, another company's invitation: refused.
func TestInvitationSignIn(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	p := ssotest.New(t, "wmanager", "s3cret")
	f := sso.Form{Name: "IdP", Issuer: p.Issuer, ClientID: "wmanager", ClientSecret: "s3cret", MFAAmr: []string{"mfa"},
		Mapping: []sso.Rule{{Group: "wm-admins", Role: sso.RoleAdmin}}}
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	employee := func(company, email string) string {
		t.Helper()
		var id string
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, 'E', $2, now()) RETURNING id`, company, email).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	invite := func(company, emp string) string {
		t.Helper()
		tok, _, err := records.InviteEmployee(ctx, e.s, e.admin, company, emp, now)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	count := func(sql string, args ...any) int {
		t.Helper()
		var n int
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	invited := func(company, emp, email string, claims map[string]any) (sso.Result, error) {
		t.Helper()
		st, err := sso.StartInvitation(ctx, e.s, p.Client(), company, emp, email, redirect, now)
		if err != nil {
			return sso.Result{}, err
		}
		cb, _ := url.Parse(p.Authorize(t, st.URL, claims))
		if p.LastAuth.Get("login_hint") != email {
			t.Fatalf("the login hint: %v", p.LastAuth)
		}
		return sso.Finish(ctx, e.s, p.Client(), st.State, cb.Query().Get("code"), redirect, now)
	}
	eva := map[string]any{"sub": "s-eva", "email": "eva@acme.example", "email_verified": true, "name": "Eva", "groups": []string{"staff"}}

	// Not an invitation's, none waiting: no role, refused as before
	if _, err := signIn(t, e, p, "eva@acme.example", "", eva, now); !errors.Is(err, sso.ErrNoRole) {
		t.Fatalf("a sign-in with no role: %v", err)
	}
	ev := employee(e.acme, "Eva@Acme.Example")
	tok := invite(e.acme, ev)
	// The provider's e-mail another than the invitation's: refused, nothing made
	other := map[string]any{"sub": "s-bob", "email": "bob@acme.example", "email_verified": true, "groups": []string{"staff"}}
	if _, err := invited(e.acme, ev, "eva@acme.example", other); !errors.Is(err, sso.ErrInvitationEmail) ||
		count(`SELECT count(*) FROM accounts WHERE email IN ('bob@acme.example', 'eva@acme.example')`) != 0 ||
		count(`SELECT count(*) FROM audit_log WHERE chain = 'server' AND convert_from(entry, 'UTF8') LIKE '%"sso.refused"%' AND convert_from(entry, 'UTF8') LIKE '%bob@acme.example%'`) != 1 ||
		count(`SELECT count(*) FROM audit_log WHERE chain = $1 AND convert_from(entry, 'UTF8') LIKE '%bob@acme.example%'`, "company:"+e.acme) != 0 {
		t.Fatalf("another e-mail: %v", err)
	}
	// The invitation's: the account of SSO's made with no role, in the logs naming the employee
	res, err := invited(e.acme, ev, "eva@acme.example", eva)
	if err != nil || res.AccountID == "" || res.Proven {
		t.Fatalf("the invitation's sign-in: %+v %v", res, err)
	}
	if count(`SELECT count(*) FROM accounts WHERE id = $1 AND sso AND sso_connection IS NOT NULL AND password_hash IS NULL`, res.AccountID) != 1 ||
		count(`SELECT count(*) FROM memberships WHERE account_id = $1`, res.AccountID) != 0 ||
		count(`SELECT count(*) FROM audit_log WHERE chain = 'server' AND convert_from(entry, 'UTF8') LIKE '%"sso.signin"%' AND convert_from(entry, 'UTF8') LIKE '%'||$1||'%'`,
			ev) != 1 {
		t.Fatal("the account made, or its entry")
	}
	// Not accepted yet, signed in again (not at the page: its TOTP not set up, another device): kept, its invitation
	// waiting
	if r, err := signIn(t, e, p, "eva@acme.example", "", eva, now); err != nil || r.AccountID != res.AccountID {
		t.Fatalf("signed in again, not accepted yet: %+v %v", r, err)
	}
	// Accepted (signed in, as any invitation): bound; its next sign-ins keep it with no membership
	if _, err := records.TakeInvitation(ctx, e.s, tok, auth.Opener{AccountID: res.AccountID, SSO: res.ConnectionID, SecondFactor: "provider"}, now); err != nil {
		t.Fatal(err)
	}
	again, err := signIn(t, e, p, "eva@acme.example", "", eva, now)
	if err != nil || again.AccountID != res.AccountID || count(`SELECT count(*) FROM accounts WHERE id = $1`, res.AccountID) != 1 {
		t.Fatalf("signed in again, bound: %+v %v", again, err)
	}
	// A member's link by the employee's account at the provider: refused, the company's entry without its e-mail
	var lou string
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, name) VALUES ('lou@acme.example', 'Lou') RETURNING id::text`).Scan(&lou); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'person')`, lou, e.acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	lk, err := sso.StartLink(ctx, e.s, p.Client(), lou, redirect, now)
	if err != nil {
		t.Fatal(err)
	}
	lcb, _ := url.Parse(p.Authorize(t, lk.URL, eva))
	if _, err := sso.Finish(ctx, e.s, p.Client(), lk.State, lcb.Query().Get("code"), redirect, now); !errors.Is(err, sso.ErrLinkTaken) {
		t.Fatalf("a link by the employee's account: %v", err)
	}
	// Disabled by the owner: refused, the refusal in both logs (the company's without the e-mail)
	e.exec(`UPDATE accounts SET disabled = true WHERE id = $1`, res.AccountID)
	if _, err := signIn(t, e, p, "eva@acme.example", "", eva, now); !errors.Is(err, sso.ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	e.exec(`UPDATE accounts SET disabled = false WHERE id = $1`, res.AccountID)
	// The company's log, every member's, has no e-mail nor subject of its employee's account (the server's has them)
	if count(`SELECT count(*) FROM audit_log WHERE chain = $1 AND (convert_from(entry, 'UTF8') LIKE '%eva@acme.example%' OR convert_from(entry, 'UTF8') LIKE '%s-eva%')`,
		"company:"+e.acme) != 0 ||
		count(`SELECT count(*) FROM audit_log WHERE chain = $1 AND convert_from(entry, 'UTF8') LIKE '%"non_member":true%'`, "company:"+e.acme) != 5 ||
		count(`SELECT count(*) FROM audit_log WHERE chain = 'server' AND convert_from(entry, 'UTF8') LIKE '%"sso.signin"%' AND convert_from(entry, 'UTF8') LIKE '%eva@acme.example%'`) != 3 {
		t.Fatal("the logs of an employee's account's sign-ins")
	}
	// Unbound (her employee removed), a member of another company: signed in, her e-mail not in the company's log
	// (which still names her employee by id)
	e.exec(`INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'person')`, res.AccountID, e.other)
	e.exec(`DELETE FROM employees WHERE id = $1`, ev)
	if r, err := signIn(t, e, p, "eva@acme.example", "", eva, now); err != nil || r.AccountID != res.AccountID {
		t.Fatalf("signed in, unbound, a member elsewhere: %+v %v", r, err)
	}
	// No member anywhere: the next sign-in removes it, as an account of SSO's with no role is
	e.exec(`DELETE FROM memberships WHERE account_id = $1`, res.AccountID)
	if _, err := signIn(t, e, p, "eva@acme.example", "", eva, now); !errors.Is(err, sso.ErrNoRole) ||
		count(`SELECT count(*) FROM accounts WHERE id = $1`, res.AccountID) != 0 ||
		count(`SELECT count(*) FROM audit_log WHERE chain = $1 AND convert_from(entry, 'UTF8') LIKE '%eva@acme.example%'`, "company:"+e.acme) != 0 ||
		count(`SELECT count(*) FROM audit_log WHERE chain = $1 AND convert_from(entry, 'UTF8') LIKE '%"removed":true%' AND convert_from(entry, 'UTF8') LIKE '%"non_member":true%'`,
			"company:"+e.acme) != 1 {
		t.Fatalf("signed in, unbound: %v", err)
	}
	// Its invitation gone meanwhile (the employee removed, or it taken): refused at the sign-in's end
	ev = employee(e.acme, "eva@acme.example")
	invite(e.acme, ev)
	st, err := sso.StartInvitation(ctx, e.s, p.Client(), e.acme, ev, "eva@acme.example", redirect, now)
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := url.Parse(p.Authorize(t, st.URL, eva))
	e.exec(`DELETE FROM employee_invitations WHERE employee_id = $1`, ev)
	if _, err := sso.Finish(ctx, e.s, p.Client(), st.State, cb.Query().Get("code"), redirect, now); !errors.Is(err, sso.ErrInvitation) ||
		count(`SELECT count(*) FROM accounts WHERE email = 'eva@acme.example'`) != 0 {
		t.Fatalf("the invitation gone: %v", err)
	}
	// Past its time when the sign-in ends: refused too
	invite(e.acme, ev)
	st, err = sso.StartInvitation(ctx, e.s, p.Client(), e.acme, ev, "eva@acme.example", redirect, now)
	if err != nil {
		t.Fatal(err)
	}
	cb, _ = url.Parse(p.Authorize(t, st.URL, eva))
	e.exec(`UPDATE employee_invitations SET expires_at = $2 WHERE employee_id = $1`, ev, now.Add(-time.Second))
	if _, err := sso.Finish(ctx, e.s, p.Client(), st.State, cb.Query().Get("code"), redirect, now); !errors.Is(err, sso.ErrInvitation) ||
		count(`SELECT count(*) FROM accounts WHERE email = 'eva@acme.example'`) != 0 {
		t.Fatalf("the invitation past its time: %v", err)
	}
	// An e-mail outside the connection's domains, or a company with no connection of its own: no sign-in
	out := employee(e.acme, "eva@private.example")
	invite(e.acme, out)
	if _, err := sso.StartInvitation(ctx, e.s, p.Client(), e.acme, out, "eva@private.example", redirect, now); !errors.Is(err, sso.ErrNoDomain) {
		t.Fatalf("outside the domains: %v", err)
	}
	e.exec(`INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin')`, e.admin, e.other)
	oe := employee(e.other, "eva@acme.example")
	invite(e.other, oe)
	if _, err := sso.StartInvitation(ctx, e.s, p.Client(), e.other, oe, "eva@acme.example", redirect, now); !errors.Is(err, sso.ErrNoDomain) {
		t.Fatalf("a company with no connection of its own: %v", err)
	}
	// Another company's invitation, its employee named in a sign-in through Acme's connection: refused
	if _, err := invited(e.acme, oe, "eva@acme.example", eva); !errors.Is(err, sso.ErrInvitation) {
		t.Fatalf("another company's invitation: %v", err)
	}
	if count(`SELECT count(*) FROM accounts WHERE email = 'eva@acme.example'`) != 0 {
		t.Fatal("an account made by a refused sign-in")
	}
}

// The same through a SAML connection: the invitation kept with its sign-in.
func TestInvitationSignInSAML(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	p := ssotest.NewSAML(t)
	f := sso.Form{Kind: sso.KindSAML, Name: "Keycloak SAML", MetadataURL: p.MetadataURL, GroupsClaim: "groups", MFAAcr: []string{twoFactor},
		Mapping: []sso.Rule{{Group: "wm-admins", Role: sso.RoleAdmin}}}
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	c, _, _ := sso.Get(ctx, e.s, e.admin, e.acme)
	md, err := sso.SAMLMetadata(ctx, e.s, c.ID, base)
	if err != nil {
		t.Fatal(err)
	}
	var emp string
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, 'E', 'a@acme.example', now()) RETURNING id`, e.acme).Scan(&emp)
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := records.InviteEmployee(ctx, e.s, e.admin, e.acme, emp, now); err != nil {
		t.Fatal(err)
	}
	st, err := sso.StartInvitation(ctx, e.s, nil, e.acme, emp, "a@acme.example", redirect, now)
	if err != nil || !st.SAML {
		t.Fatalf("started: %+v %v", st, err)
	}
	_, form := p.Answer(t, st.URL, md, ssotest.SAMLAnswer{Now: now, Session: saml.Session{NameID: "a@acme.example",
		NameIDFormat: string(saml.EmailAddressNameIDFormat), AuthnContextClassRef: passwordOnly, CustomAttributes: []saml.Attribute{groupsAttr("groups", "staff")}}})
	res, err := sso.FinishSAML(ctx, e.s, form.Get("RelayState"), form.Get("SAMLResponse"), base, now)
	if err != nil || res.AccountID == "" {
		t.Fatalf("the invitation's SAML sign-in: %+v %v", res, err)
	}
}
