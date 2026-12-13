package sso_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/sso"
	"github.com/lechup/wmanager/server/internal/sso/ssotest"
	"github.com/lechup/wmanager/server/internal/store"
)

const (
	base         = "https://wm.example.com"
	passwordOnly = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	twoFactor    = "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract"
)

// groupsOf is a SAML attribute of groups, as Authentik and Keycloak send them: one attribute, a value each.
func groupsAttr(name string, groups ...string) saml.Attribute {
	a := saml.Attribute{Name: name, NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"}
	for _, g := range groups {
		a.Values = append(a.Values, saml.AttributeValue{Type: "xs:string", Value: g})
	}
	return a
}

// A sign-in through a SAML connection: the request signed, for a fresh sign-in ForceAuthn, never a transient NameID
// asked for; the response checked (signed, encrypted to the panel, answering the request, each assertion once); the
// account the connection's, by the NameID; its e-mail the NameID or the connection's attribute; its groups every
// value of the connection's attribute; the provider's second factor by its AuthnContextClassRef; its freshness by the
// AuthnInstant.
func TestSAMLSignIn(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	p := ssotest.NewSAML(t)
	f := sso.Form{Kind: sso.KindSAML, Name: "Keycloak SAML", MetadataURL: p.MetadataURL, GroupsClaim: "groups", MFAAcr: []string{twoFactor},
		Mapping: []sso.Rule{{Group: "wm-admins", Role: sso.RoleAdmin}, {Group: "helpdesk", Role: sso.RolePerson, Units: []string{"office"},
			Rights: []string{"data"}}}}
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
	start := func(fresh bool) sso.Started {
		t.Helper()
		st, err := sso.Start(ctx, e.s, nil, "a@acme.example", "", redirect, fresh, now)
		if err != nil || !st.SAML {
			t.Fatalf("started: %+v %v", st, err)
		}
		return st
	}
	answer := func(st sso.Started, a ssotest.SAMLAnswer) (string, string) {
		t.Helper()
		if a.Now.IsZero() {
			a.Now = now
		}
		acs, form := p.Answer(t, st.URL, md, a)
		if acs != base+sso.SAMLACSPath || form.Get("RelayState") != st.State {
			t.Fatalf("the answer: %s %v", acs, form)
		}
		return form.Get("RelayState"), form.Get("SAMLResponse")
	}
	finish := func(state, response string) (sso.Result, error) {
		return sso.FinishSAML(ctx, e.s, state, response, base, now)
	}
	session := func(nameID, acr string, attrs ...saml.Attribute) saml.Session {
		return saml.Session{NameID: nameID, NameIDFormat: string(saml.EmailAddressNameIDFormat), AuthnContextClassRef: acr, UserCommonName: "Ann Admin",
			CustomAttributes: attrs}
	}

	// The request: signed (the provider checks it), no ForceAuthn, the NameID's format left to the provider
	st := start(false)
	if force, format := ssotest.LastRequest(t, st.URL); force || format != string(saml.UnspecifiedNameIDFormat) {
		t.Fatalf("the request: %v %q", force, format)
	}
	// The first sign-in: an account made, an administrator, a password only (the panel's second factor next)
	res, err := finish(answer(st, ssotest.SAMLAnswer{Session: session("a@acme.example", passwordOnly, groupsAttr("groups", "wm-admins", "other"))}))
	if err != nil || res.AccountID == "" || res.Proven || !res.AuthTime.Equal(now) || res.ConnectionID != c.ID {
		t.Fatalf("signed in: %+v %v", res, err)
	}
	ann := res.AccountID
	if role, byConn, _ := e.membership(ann, e.acme); role != "admin" || !byConn {
		t.Fatalf("the role: %s %v", role, byConn)
	}
	var name string
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT name FROM accounts WHERE id = $1`, ann).Scan(&name)
	}); err != nil || name != "Ann Admin" {
		t.Fatalf("the name: %q %v", name, err)
	}
	// The second factor proven, the groups from two attributes of the name (merged): the same account, a person now
	res, err = finish(answer(start(false), ssotest.SAMLAnswer{Session: session("a@acme.example", twoFactor, groupsAttr("groups"),
		groupsAttr("groups", "helpdesk"))}))
	if err != nil || res.AccountID != ann || !res.Proven {
		t.Fatalf("proven: %+v %v", res, err)
	}
	if role, _, rights := e.membership(ann, e.acme); role != "person" || rights != "office/data" {
		t.Fatalf("a person: %s %s", role, rights)
	}

	// Fresh: ForceAuthn asked for, the AuthnInstant before the start refused
	st = start(true)
	if force, _ := ssotest.LastRequest(t, st.URL); !force {
		t.Fatal("no ForceAuthn")
	}
	old := session("a@acme.example", twoFactor, groupsAttr("groups", "wm-admins"))
	old.CreateTime = now.Add(-time.Hour)
	if _, err := finish(answer(st, ssotest.SAMLAnswer{Session: old})); !errors.Is(err, sso.ErrNotFresh) {
		t.Fatalf("not fresh: %v", err)
	}
	if res, err := finish(answer(start(true), ssotest.SAMLAnswer{Session: session("a@acme.example", twoFactor, groupsAttr("groups", "wm-admins"))})); err != nil ||
		res.AccountID != ann {
		t.Fatalf("fresh: %+v %v", res, err)
	}

	// Refused: a transient NameID, no groups, Entra ID's groups left out, a response broken, another request's answer,
	// one assertion twice, a flow gone, an OIDC finish of a SAML flow
	tr := session("x-1234", passwordOnly, groupsAttr("groups", "wm-admins"))
	tr.NameIDFormat = string(saml.TransientNameIDFormat)
	if _, err := finish(answer(start(false), ssotest.SAMLAnswer{Session: tr})); !errors.Is(err, sso.ErrTransient) {
		t.Errorf("transient: %v", err)
	}
	if _, err := finish(answer(start(false), ssotest.SAMLAnswer{Session: session("a@acme.example", passwordOnly)})); !errors.Is(err, sso.ErrGroups) {
		t.Errorf("no groups: %v", err)
	}
	if _, err := finish(answer(start(false), ssotest.SAMLAnswer{Session: session("a@acme.example", passwordOnly, groupsAttr("groups", "wm-admins"),
		groupsAttr("http://schemas.microsoft.com/claims/groups.link", "https://graph.microsoft.com/v1.0/users/x/getMemberObjects"))})); !errors.Is(err, sso.ErrGroups) {
		t.Errorf("groups left out: %v", err)
	}
	state, resp := answer(start(false), ssotest.SAMLAnswer{Session: session("a@acme.example", passwordOnly, groupsAttr("groups", "wm-admins"))})
	raw, _ := base64.StdEncoding.DecodeString(resp)
	raw[len(raw)/2] ^= 1
	if _, err := finish(state, base64.StdEncoding.EncodeToString(raw)); !errors.Is(err, sso.ErrProvider) {
		t.Errorf("broken: %v", err)
	}
	if _, err := finish(state, resp); !errors.Is(err, sso.ErrFlow) {
		t.Errorf("its flow gone: %v", err)
	}
	st1, st2 := start(false), start(false)
	_, resp = answer(st1, ssotest.SAMLAnswer{Session: session("a@acme.example", passwordOnly, groupsAttr("groups", "wm-admins"))})
	if _, err := finish(st2.State, resp); !errors.Is(err, sso.ErrProvider) {
		t.Errorf("another request's answer: %v", err)
	}
	if _, err := finish("not-a-state", resp); !errors.Is(err, sso.ErrFlow) {
		t.Errorf("no flow: %v", err)
	}
	twice := ssotest.SAMLAnswer{Session: session("a@acme.example", passwordOnly, groupsAttr("groups", "wm-admins")), AssertionID: "id-twice"}
	if _, err := finish(answer(start(false), twice)); err != nil {
		t.Fatalf("once: %v", err)
	}
	if _, err := finish(answer(start(false), twice)); !errors.Is(err, sso.ErrProvider) {
		t.Errorf("twice: %v", err)
	}
	if _, err := sso.Finish(ctx, e.s, nil, start(false).State, "code", redirect, now); !errors.Is(err, sso.ErrConnectionGone) {
		t.Errorf("OIDC's finish: %v", err)
	}

	// The e-mail from the connection's attribute, the NameID an opaque id: another account; two values refused
	f.EmailAttribute = "mail"
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	withMail := session("8c1f-opaque", passwordOnly, groupsAttr("groups", "helpdesk"))
	withMail.NameIDFormat = string(saml.PersistentNameIDFormat)
	withMail.UserEmail = "b@acme.example"
	res, err = finish(answer(start(false), ssotest.SAMLAnswer{Session: withMail}))
	if err != nil || res.AccountID == ann {
		t.Fatalf("by the attribute: %+v %v", res, err)
	}
	var email, subject string
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT a.email, i.subject FROM accounts a JOIN sso_identities i ON i.account_id = a.id WHERE a.id = $1`, res.AccountID).
			Scan(&email, &subject)
	}); err != nil || email != "b@acme.example" || subject != "8c1f-opaque" {
		t.Fatalf("the account: %s %s %v", email, subject, err)
	}
	withMail.CustomAttributes = append(withMail.CustomAttributes, saml.Attribute{Name: "mail", Values: []saml.AttributeValue{{Value: "c@acme.example"}}})
	if _, err := finish(answer(start(false), ssotest.SAMLAnswer{Session: withMail})); !errors.Is(err, sso.ErrEmail) {
		t.Errorf("two e-mails: %v", err)
	}

	// The assertions taken are kept until past their time
	var kept int
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM sso_saml_assertions WHERE expires_at > $1`, now).Scan(&kept)
	}); err != nil || kept < 5 {
		t.Fatalf("kept: %d %v", kept, err)
	}
	if _, err := sso.FinishSAML(ctx, e.s, start(false).State, "!", base, now.Add(time.Hour)); !errors.Is(err, sso.ErrFlow) {
		t.Errorf("a flow past its time: %v", err)
	}
}
