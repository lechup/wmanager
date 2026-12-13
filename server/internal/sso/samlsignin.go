package sso

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/lechup/wmanager/server/internal/store"
)

// The sign-in through a SAML connection (v1.3, requirement 20b, its second part; docs/v1.3.md "20 SSO for the panel",
// trial 40): the request signed with the connection's key, sent by the HTTP-Redirect binding, a fresh sign-in asked
// for by ForceAuthn; the response posted back to the assertion consumer service, checked by crewjam/saml (signed by
// the metadata's certificates, not with SHA-1; decrypted with the connection's key, CBC only inside a signed
// response; answering the flow's request; for the panel; in its time), each assertion taken once; then as OIDC's:
// the e-mail, the groups, the account, the roles. The provider's second factor is proven by the connection's
// AuthnContextClassRef values; its time of the sign-in is the AuthnInstant.

// SAMLResponseMax is the most a SAML response may be, decoded.
const SAMLResponseMax = 1 << 20

// Errors of a SAML sign-in, each said to the person as it is.
var (
	// ErrTransient is a provider's NameID of the transient format: another each sign-in, it can't find an account
	ErrTransient = errors.New("sso: the provider's NameID is transient: set it to persistent, or to the e-mail")
	// ErrDenied is a provider's answer that it didn't sign the person in (they cancelled, the app isn't theirs)
	ErrDenied = errors.New("sso: the provider didn't sign in")
)

// groupsOverflow is Entra ID's attribute in place of the groups when they are too many (over 150).
const groupsOverflow = "http://schemas.microsoft.com/claims/groups.link"

// samlNames are the attributes of a person's name, by their Name or FriendlyName, the first there taken.
var samlNames = []string{"displayName", "http://schemas.microsoft.com/identity/claims/displayname", "cn"}

// samlSP is the panel as a SAML connection's service provider for a sign-in, base its public address: the identity
// provider's metadata as kept (its entity id still the connection's), the connection's key, the time now.
func samlSP(ctx context.Context, s *store.Store, c *conn, base string, now time.Time) (*saml.ServiceProvider, *idp, error) {
	var metadata string
	var key *rsa.PrivateKey
	var cert *x509.Certificate
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT saml_metadata FROM sso_connections WHERE id = $1 AND kind = 'saml'`, c.id).Scan(&metadata)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConnectionGone
		}
		if err != nil {
			return err
		}
		key, cert, err = samlKey(ctx, tx, c.id)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	d, err := parseIdP([]byte(metadata), now)
	if err != nil { // its certificates past their time since: the administrators read its metadata again
		return nil, nil, errors.Join(ErrProvider, err)
	}
	if d.entityID != c.issuer {
		return nil, nil, ErrConnectionGone
	}
	sp, err := serviceProvider(c.id, base, key, cert)
	if err != nil {
		return nil, nil, err
	}
	sp.IDPMetadata = d.desc
	sp.Clock = dsig.NewFakeClockAt(now)
	sp.RequireSignedResponseForCBC = true
	sp.RejectSHA1Signatures = true
	return sp, d, nil
}

// startSAML starts a sign-in (or a link by linkAccount) through a SAML connection: its request signed, to the
// provider's single sign-on service by the HTTP-Redirect binding, the state its RelayState; ForceAuthn when fresh.
// redirect is OIDC's redirect URI, the panel's public address and CallbackPath.
func startSAML(ctx context.Context, s *store.Store, c *conn, redirect string, fresh bool, linkAccount string, now time.Time) (Started, error) {
	base, ok := strings.CutSuffix(redirect, CallbackPath)
	if !ok {
		return Started{}, errors.New("sso: the redirect URI isn't the panel's callback")
	}
	sp, d, err := samlSP(ctx, s, c, base, now)
	if err != nil {
		return Started{}, err
	}
	if fresh {
		force := true
		sp.ForceAuthn = &force
	}
	req, err := sp.MakeAuthenticationRequest(d.ssoURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return Started{}, err
	}
	state := random()
	if err := saveFlow(ctx, s, state, c, req.ID, "", fresh, linkAccount, now); err != nil {
		return Started{}, err
	}
	u, err := req.Redirect(state, sp)
	if err != nil {
		return Started{}, err
	}
	return Started{URL: u.String(), State: state, SAML: true}, nil
}

// FinishSAML finishes a sign-in a SAML provider posted back to the assertion consumer service, base the panel's
// public address: the flow of the state (its RelayState: one-shot, in its time, its connection's issuer and kind the
// same); the response (its SAMLResponse, base64) checked; the assertion taken once (its ID kept until it is past its
// time); its NameID not transient; the e-mail from the connection's attribute, or the NameID; the groups from every
// attribute of the connection's name (Name or FriendlyName), none left out; then as Finish.
func FinishSAML(ctx context.Context, s *store.Store, state, response, base string, now time.Time) (Result, error) {
	f, err := takeFlow(ctx, s, state, KindSAML, now)
	if err != nil {
		return Result{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(response), ""))
	if err != nil || len(raw) == 0 || len(raw) > SAMLResponseMax {
		return Result{}, errors.Join(ErrProvider, errors.New("sso: the SAML response isn't base64, or is too large"))
	}
	sp, _, err := samlSP(ctx, s, f.c, base, now)
	if err != nil {
		return Result{}, err
	}
	as, err := sp.ParseXMLResponse(raw, []string{f.nonce}, sp.AcsURL)
	if err != nil {
		// crewjam's error says only "Authentication failed"; its private one says why (never the response)
		var ire *saml.InvalidResponseError
		if errors.As(err, &ire) && ire.PrivateErr != nil {
			err = ire.PrivateErr
		}
		if bs := (saml.ErrBadStatus{}); errors.As(err, &bs) { // a status not Success: the person cancelled, or wasn't let in
			return Result{}, errors.Join(ErrDenied, err)
		}
		return Result{}, errors.Join(ErrProvider, err)
	}
	if as.ID == "" {
		return Result{}, errors.Join(ErrProvider, errors.New("sso: the assertion has no ID"))
	}
	// Each assertion once, kept until it is past its time (the flow's request answered is gone already: this stands
	// for a provider answering one request twice)
	until := now.Add(FlowLife)
	if as.Conditions != nil && as.Conditions.NotOnOrAfter.After(until) {
		until = as.Conditions.NotOnOrAfter
	}
	if as.Subject != nil {
		for _, sc := range as.Subject.SubjectConfirmations {
			if sc.SubjectConfirmationData != nil && sc.SubjectConfirmationData.NotOnOrAfter.After(until) {
				until = sc.SubjectConfirmationData.NotOnOrAfter
			}
		}
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM sso_saml_assertions WHERE expires_at < $1`, now); err != nil {
			return err
		}
		h := sha256.Sum256([]byte(f.c.id + " " + as.ID))
		tag, err := tx.Exec(ctx, `INSERT INTO sso_saml_assertions (id_hash, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
			h[:], until.Add(5*time.Minute))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errors.Join(ErrProvider, errors.New("sso: the assertion was taken already"))
		}
		return nil
	}); err != nil {
		return Result{}, err
	}
	if as.Subject == nil || as.Subject.NameID == nil {
		return Result{}, errors.Join(ErrProvider, errors.New("sso: the assertion has no NameID"))
	}
	nid := as.Subject.NameID
	if nid.Format == string(saml.TransientNameIDFormat) {
		return Result{}, ErrTransient
	}
	if nid.Value == "" || strings.TrimSpace(nid.Value) != nid.Value { // " bob" isn't "bob": the same as OIDC's subject, never trimmed
		return Result{}, errors.Join(ErrProvider, errors.New("sso: the NameID is empty, or has spaces at its ends"))
	}
	a := answer{subject: nid.Value}
	if len(as.AuthnStatements) > 0 {
		st := as.AuthnStatements[0]
		a.authTime = st.AuthnInstant
		if st.AuthnContext.AuthnContextClassRef != nil {
			a.acr = strings.TrimSpace(st.AuthnContext.AuthnContextClassRef.Value)
		}
	}
	c := f.c
	found := false
	emails := map[string]bool{}             // the e-mail attribute's values, folded (an attribute sent twice, by Name and by FriendlyName, is one)
	names := make([]string, len(samlNames)) // the first value of each of the name's attributes, in samlNames' order
	for _, st := range as.AttributeStatements {
		for _, at := range st.Attributes {
			is := func(n string) bool { return n != "" && (at.Name == n || at.FriendlyName == n) }
			if at.Name == groupsOverflow {
				a.groupsErr = ErrGroups
			}
			if is(c.groupsClaim) {
				found = true
				for _, v := range at.Values {
					if g := strings.TrimSpace(v.Value); g != "" {
						a.groups = append(a.groups, g)
					}
				}
			}
			if is(c.emailAttribute) {
				for _, v := range at.Values {
					if m, _ := foldEmail(strings.TrimSpace(v.Value)); m != "" {
						emails[m] = true
						a.email = v.Value
					}
				}
			}
			for i, n := range samlNames {
				if names[i] == "" && is(n) && len(at.Values) > 0 {
					names[i] = at.Values[0].Value
				}
			}
		}
	}
	for _, n := range names {
		if a.name == "" {
			a.name = n
		}
	}
	if !found && a.groupsErr == nil {
		a.groupsErr = ErrGroups
	}
	switch {
	case c.emailAttribute == "":
		a.email = nid.Value
	case len(emails) != 1: // none, or several: which is the person's isn't known
		a.email = ""
	}
	return signIn(ctx, s, f, a, now)
}
