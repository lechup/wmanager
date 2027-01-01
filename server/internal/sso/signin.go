package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"maps"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// The sign-in through a connection (v1.3, requirement 20a; docs/v1.3.md "20 SSO for the panel"): OIDC's code flow with
// PKCE and a nonce, the flow kept by the server; the provider's ID token checked (its issuer, audience, time, nonce,
// keys: go-oidc, its fetches through the guarded, limited client); the e-mail in a domain the owner approved for the
// connection; the account the connection's, by the issuer and the provider's subject; the roles set again from the
// groups; the provider's second factor proven by the connection's amr or acr values, else the panel's own next.

// CallbackPath is the panel's redirect URI of OIDC's sign-ins, after its public address.
const CallbackPath = "/signin/sso/callback"

// FlowLife is how long a sign-in may take at the provider.
const FlowLife = 10 * time.Minute

// FreshSkew is how far the provider's clock may be behind for a fresh sign-in's auth_time.
const FreshSkew = time.Minute

// Errors of a sign-in, each said to the person as it is.
var (
	ErrNoDomain       = errors.New("sso: no connection signs in this e-mail's domain")
	ErrFlow           = errors.New("sso: the sign-in isn't one under way (ended, or another browser's)")
	ErrProvider       = errors.New("sso: the provider's answer doesn't check")
	ErrEmail          = errors.New("sso: the provider's e-mail isn't one in a domain this connection signs in, or it isn't verified")
	ErrGroups         = errors.New("sso: the provider gave no groups, or left some out (too many)")
	ErrNoRole         = errors.New("sso: the provider's groups give no role here")
	ErrAccountExists  = errors.New("sso: an account of this e-mail exists already: it is linked by its owner, or the server's")
	ErrNotFresh       = errors.New("sso: the provider didn't sign in afresh")
	ErrConnectionGone = errors.New("sso: the connection changed or went during the sign-in")
	ErrDisabled       = errors.New("sso: the account is disabled")
	ErrClosed         = errors.New("sso: the connection's company is closed")
)

// Errors of an invitation's sign-in (v1.5, part 44d-3): its invitation gone (taken, past its time, the employee left or
// removed, the company closed), or the provider's e-mail another than the invitation's.
var (
	ErrInvitation      = errors.New("sso: the invitation is no longer good")
	ErrInvitationEmail = errors.New("sso: the provider's e-mail isn't the invitation's")
)

// Started is a sign-in to send to the provider: its address, and the state to bind to the browser; SAML's when the
// provider posts its answer back (a cross-site POST: the browser's cookie of it must be SameSite=None).
type Started struct {
	URL, State string
	SAML       bool
}

// Result is a sign-in the provider gave: the account, its connection, the provider's time of it (zero when its token
// has no auth_time: a time not known is never fresh), whether the provider proved its second factor, and whether the
// sign-in linked the account (its sessions ended).
type Result struct {
	AccountID, ConnectionID string
	AuthTime                time.Time
	Proven, Linked          bool
}

// nullable is NULL for "".
func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// conn is a connection with its secret, for a sign-in.
type conn struct {
	id, company, kind, name, issuer, clientID, secret, groupsClaim string
	emailAttribute                                                 string // SAML's ("" the NameID)
	mfaAmr, mfaAcr                                                 []string
	rules                                                          []Rule
	closed                                                         bool // a company's, the company closed
}

func loadConn(ctx context.Context, tx pgx.Tx, where string, args ...any) (*conn, error) {
	var c conn
	var company *string
	var mapping []byte
	err := tx.QueryRow(ctx, `SELECT id, company_id::text, kind, name, issuer, coalesce(client_id, ''), coalesce(client_secret, ''), groups_claim,
	                                coalesce(email_attribute, ''), mfa_amr, mfa_acr, mapping,
	                                coalesce((SELECT c.closed_at IS NOT NULL FROM companies c WHERE c.id = sso_connections.company_id), false)
	                         FROM sso_connections `+where, args...).
		Scan(&c.id, &company, &c.kind, &c.name, &c.issuer, &c.clientID, &c.secret, &c.groupsClaim, &c.emailAttribute, &c.mfaAmr, &c.mfaAcr, &mapping,
			&c.closed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if company != nil {
		c.company = *company
	}
	return &c, json.Unmarshal(mapping, &c.rules)
}

// foldEmail is a provider's e-mail in lower case, as the panel keeps e-mails; false when a character other than ASCII
// folds into ASCII (the Kelvin sign into "k"): another e-mail would pass for an account's.
func foldEmail(e string) (string, bool) {
	ok := true
	out := strings.Map(func(r rune) rune {
		if r < utf8.RuneSelf {
			return unicode.ToLower(r)
		}
		l := unicode.ToLower(r)
		if l < utf8.RuneSelf {
			ok = false
		}
		return l
	}, e)
	return out, ok
}

// emailDomain is an e-mail's domain, in lower case ("" for none).
func emailDomain(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at < 1 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(email[at+1:]))
}

func random() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashState(state string) []byte {
	h := sha256.Sum256([]byte(state))
	return h[:]
}

func (c *conn) oauth(p *oidc.Provider, redirect string) *oauth2.Config {
	return &oauth2.Config{ClientID: c.clientID, ClientSecret: c.secret, Endpoint: p.Endpoint(), RedirectURL: redirect,
		Scopes: []string{oidc.ScopeOpenID, "email", "profile"}}
}

// Start starts a sign-in: through the connection whose approved domain the e-mail is in (connectionID ""), or through
// the connection named (its own link). fresh asks the provider for a fresh sign-in (prompt=login, max_age=0), whose
// auth_time Finish checks. ErrNoDomain when no connection signs the e-mail in.
func Start(ctx context.Context, s *store.Store, client *http.Client, email, connectionID, redirect string, fresh bool, now time.Time) (Started, error) {
	return start(ctx, s, client, email, connectionID, redirect, fresh, kept{}, now)
}

// StartInvitation starts a sign-in at an employee's invitation's page (v1.5, part 44d-3, decided 2027-01-01): through
// the connection of the invitation's company, its own, that signs the invitation's e-mail in (ErrNoDomain when none:
// the administrator corrects the e-mail or has its domain approved). Its end makes the account of SSO's of the e-mail
// though the provider's groups give it no role, when the invitation is still good and the provider's e-mail its
// (Finish); the invitation is accepted then as any is, signed in.
func StartInvitation(ctx context.Context, s *store.Store, client *http.Client, companyID, employeeID, email, redirect string, now time.Time) (Started, error) {
	return start(ctx, s, client, email, "", redirect, false, kept{invitation: employeeID, company: companyID}, now)
}

// kept is what a sign-in under way keeps besides its connection: the account a link is for (linkAccount), or the
// employee an invitation's is for (invitation; company, the invitation's, whose own connection it goes through).
type kept struct {
	linkAccount, invitation, company string
}

// start starts a sign-in, or a link, or an invitation's (k).
func start(ctx context.Context, s *store.Store, client *http.Client, email, connectionID, redirect string, fresh bool, k kept, now time.Time) (Started, error) {
	var c *conn
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		if k.invitation != "" {
			c, err = loadConn(ctx, tx, `WHERE company_id::text = $1 AND EXISTS (SELECT 1 FROM sso_domains d WHERE d.connection_id = sso_connections.id
			                                                                 AND d.domain = $2 AND d.approved_at IS NOT NULL)`,
				k.company, emailDomain(email))
		} else if connectionID != "" {
			// A connection's own link starts only for one that signs some domain in: no administrator makes the
			// panel's address a way to any page
			c, err = loadConn(ctx, tx, `WHERE id::text = $1 AND EXISTS (SELECT 1 FROM sso_domains d WHERE d.connection_id = sso_connections.id
			                                                            AND d.approved_at IS NOT NULL)`, connectionID)
		} else {
			c, err = loadConn(ctx, tx, `WHERE id = (SELECT connection_id FROM sso_domains WHERE domain = $1 AND approved_at IS NOT NULL)`,
				emailDomain(email))
		}
		return err
	})
	if err != nil {
		return Started{}, err
	}
	if c == nil {
		return Started{}, ErrNoDomain
	}
	if c.closed { // a company's connection, the company closed (v1.3, requirement 26c)
		return Started{}, ErrClosed
	}
	if c.kind == KindSAML {
		return startSAML(ctx, s, c, redirect, fresh, k, now)
	}
	p, err := Discover(ctx, client, c.issuer)
	if err != nil {
		return Started{}, errors.Join(ErrProvider, err)
	}
	state, nonce, verifier := random(), random(), oauth2.GenerateVerifier()
	if err := saveFlow(ctx, s, state, c, nonce, verifier, fresh, k, now); err != nil {
		return Started{}, err
	}
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if email != "" {
		opts = append(opts, oauth2.SetAuthURLParam("login_hint", email))
	}
	if fresh {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	return Started{URL: c.oauth(p, redirect).AuthCodeURL(state, opts...), State: state}, nil
}

// saveFlow keeps a sign-in under way, bound to its state: nonce OIDC's nonce, or SAML's request's ID; verifier PKCE's
// ("" SAML's). The flows past their time go as new ones come.
func saveFlow(ctx context.Context, s *store.Store, state string, c *conn, nonce, verifier string, fresh bool, k kept, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM sso_flows WHERE expires_at < $1`, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO sso_flows (state_hash, connection_id, issuer, nonce, verifier, fresh, created_at, expires_at, link_account, invitation)
		                        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, hashState(state), c.id, c.issuer, nonce, verifier, fresh, now, now.Add(FlowLife),
			nullable(k.linkAccount), nullable(k.invitation))
		return err
	})
}

// flow is a sign-in under way, taken (one-shot): its connection as it is now, and as it was when it started (its
// issuer).
type flow struct {
	c                       *conn
	issuer, nonce, verifier string
	fresh                   bool
	started                 time.Time
	linkAccount             *string
	invitation              *string // the employee of an invitation's (v1.5, part 44d-3)
}

// takeFlow takes the sign-in under way of the state, gone once taken (in its time or not). ErrFlow when there is none
// or it is past its time; ErrConnectionGone when its connection went, or has another issuer or another kind since
// (Keycloak's SAML entity id is its realm's OIDC issuer: another provider all the same).
func takeFlow(ctx context.Context, s *store.Store, state, kind string, now time.Time) (flow, error) {
	var f flow
	expired := false
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var connID string
		var expires time.Time
		err := tx.QueryRow(ctx, `DELETE FROM sso_flows WHERE state_hash = $1
		                         RETURNING connection_id, issuer, nonce, verifier, fresh, created_at, expires_at, link_account::text, invitation::text`,
			hashState(state)).Scan(&connID, &f.issuer, &f.nonce, &f.verifier, &f.fresh, &f.started, &expires, &f.linkAccount, &f.invitation)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrFlow
		}
		if err != nil {
			return err
		}
		if now.After(expires) { // gone all the same (committed): one-shot
			expired = true
			return nil
		}
		f.c, err = loadConn(ctx, tx, `WHERE id = $1`, connID)
		return err
	})
	if err != nil {
		return flow{}, err
	}
	if expired {
		return flow{}, ErrFlow
	}
	if f.c == nil || f.c.issuer != f.issuer || f.c.kind != kind {
		return flow{}, ErrConnectionGone
	}
	return f, nil
}

// answer is what a provider says of its sign-in, its signature checked: OIDC's ID token, or SAML's assertion.
type answer struct {
	subject, email, name string
	emailVerified        *bool     // OIDC's email_verified, where the provider says
	authTime             time.Time // its time of the sign-in; zero not known (never fresh)
	amr                  []string  // OIDC's
	acr                  string    // OIDC's acr, or SAML's AuthnContextClassRef
	groups               []string
	groupsErr            error // the groups not there, or some left out (ErrGroups)
}

// Cancel ends a sign-in under way the provider refused (the person cancelled): its flow goes.
func Cancel(ctx context.Context, s *store.Store, state string) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM sso_flows WHERE state_hash = $1`, hashState(state))
		return err
	})
}

// claims are the ID token's claims a sign-in reads; the groups by the connection's claim.
type claims struct {
	Subject       string                    `json:"sub"`
	Email         string                    `json:"email"`
	EmailVerified *bool                     `json:"email_verified"`
	Name          string                    `json:"name"`
	AMR           []string                  `json:"amr"`
	ACR           string                    `json:"acr"`
	AuthTime      int64                     `json:"auth_time"`
	ClaimNames    map[string]string         `json:"_claim_names"` // Entra ID's: the groups left out (too many)
	HasGroups     *bool                     `json:"hasgroups"`    // Entra ID's implicit flow's: the same
	Raw           map[string]jsontext.Value `json:"-"`
}

// groupsOf reads the connection's claim of the groups: a list of strings (one string is one group). ErrGroups when the
// claim isn't there, or the provider says it left some out.
func groupsOf(raw map[string]jsontext.Value, cl claims, claim string) ([]string, error) {
	if _, over := cl.ClaimNames[claim]; over || (cl.HasGroups != nil && *cl.HasGroups) {
		return nil, ErrGroups
	}
	v, ok := raw[claim]
	if !ok {
		return nil, ErrGroups
	}
	var list []string
	if err := json.Unmarshal(v, &list); err == nil {
		return list, nil
	}
	var one string
	if err := json.Unmarshal(v, &one); err == nil {
		return []string{one}, nil
	}
	return nil, ErrGroups
}

// given is a role a connection's mapping gives in a company: a person's units and rights all its rules' together, and
// each right's units, those of the rules that give it (member_rights' right_groups).
type given struct {
	Role          string
	Units, Rights []string
	RightUnits    map[string][]string
}

// roles are the roles the mapping gives an account of these groups, by company: an administrator's over a person's,
// a person's units and rights joined, each right over the units of the rules that give it only (decided 2026-12-31:
// a rule giving "statistics" over one office and another "data" over two give "statistics" over the one); the
// companies the connection covers (its company, or those the owner's rules name), each with its role or none.
func (c *conn) roles(groups []string) (map[string]*given, []string) {
	out := map[string]*given{}
	covered := []string{}
	for _, r := range c.rules {
		company := c.company
		if company == "" {
			company = r.Company
		}
		if !slices.Contains(covered, company) {
			covered = append(covered, company)
		}
		if !slices.Contains(groups, r.Group) {
			continue
		}
		g := out[company]
		if g == nil {
			g = &given{Role: r.Role, RightUnits: map[string][]string{}}
			out[company] = g
		}
		if r.Role == RoleAdmin {
			g.Role, g.Units, g.Rights, g.RightUnits = RoleAdmin, nil, nil, nil
		} else if g.Role == RolePerson {
			g.Units = slices.Compact(slices.Sorted(slices.Values(append(g.Units, r.Units...))))
			g.Rights = slices.Compact(slices.Sorted(slices.Values(append(g.Rights, r.Rights...))))
			for _, right := range r.Rights {
				g.RightUnits[right] = slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(g.RightUnits[right]), r.Units...))))
			}
		}
	}
	if c.company != "" && !slices.Contains(covered, c.company) {
		covered = append(covered, c.company)
	}
	slices.Sort(covered)
	return out, covered
}

// Finish finishes a sign-in the provider sent back: the flow of the state (one-shot, in its time, its connection's
// issuer the same); the code exchanged (PKCE); the ID token checked; the e-mail in a domain the owner approved for the
// connection (verified, where the provider says); the groups there (none left out); the account found by the
// connection, the issuer and the subject, or made (without a password) when the mapping gives it a role or the
// sign-in is an invitation's (StartInvitation: the invitation still good, the provider's e-mail its), never one of an
// e-mail an account has already unless it links that account (its own link, StartLink, or the owner's consent, Allow:
// sso.link); the roles of the covered companies set again (those set by hand stay); an account left with no
// membership and no employee bound to it removed (one just linked isn't linked instead; an invitation's is kept, to be
// accepted). In the server's audit log and each covered company's (sso.signin).
func Finish(ctx context.Context, s *store.Store, client *http.Client, state, code, redirect string, now time.Time) (Result, error) {
	f, err := takeFlow(ctx, s, state, KindOIDC, now)
	if err != nil {
		return Result{}, err
	}
	c, nonce, verifier := f.c, f.nonce, f.verifier
	limited := Limited(client)
	p, err := Discover(ctx, client, c.issuer)
	if err != nil {
		return Result{}, errors.Join(ErrProvider, err)
	}
	octx, cancel := context.WithTimeout(context.WithValue(ctx, oauth2.HTTPClient, limited), 15*time.Second)
	defer cancel()
	tok, err := c.oauth(p, redirect).Exchange(octx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return Result{}, errors.Join(ErrProvider, err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return Result{}, ErrProvider
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: c.clientID, Now: func() time.Time { return now }}).Verify(oidc.ClientContext(octx, limited), rawID)
	if err != nil {
		return Result{}, errors.Join(ErrProvider, err)
	}
	if idt.Nonce != nonce {
		return Result{}, ErrProvider
	}
	var cl claims
	var raw map[string]jsontext.Value
	if err := idt.Claims(&cl); err != nil {
		return Result{}, errors.Join(ErrProvider, err)
	}
	if err := idt.Claims(&raw); err != nil {
		return Result{}, errors.Join(ErrProvider, err)
	}
	// The provider's time of its sign-in: its auth_time only. A token's iat is when the token was made, also from a
	// provider's session left in the browser, so a session without auth_time is never fresh (auth.freshSession)
	var authTime time.Time
	if cl.AuthTime > 0 {
		authTime = time.Unix(cl.AuthTime, 0)
	}
	groups, gerr := groupsOf(raw, cl, c.groupsClaim)
	return signIn(ctx, s, f, answer{subject: cl.Subject, email: cl.Email, emailVerified: cl.EmailVerified, name: cl.Name, authTime: authTime,
		amr: cl.AMR, acr: cl.ACR, groups: groups, groupsErr: gerr}, now)
}

// signIn is the part of a sign-in after the provider's answer, OIDC's or SAML's: the sign-in fresh when asked for (the
// provider's time of it within FreshSkew of its start); the e-mail; the groups; the account found, made or linked;
// its roles set again; the audit log.
func signIn(ctx context.Context, s *store.Store, f flow, a answer, now time.Time) (Result, error) {
	c, issuer, linkAccount, authTime := f.c, f.issuer, f.linkAccount, a.authTime
	// A provider's clock ahead of the panel's would make its sign-in fresh for longer than auth.FreshFor
	if authTime.After(now) {
		authTime = now
	}
	// A fresh sign-in asked for: the provider's time of it says it (Authentik leaves max_age out, trial 39; its SAML
	// AuthnInstant is its assertion's NotBefore, trial 40)
	if f.fresh && (authTime.IsZero() || authTime.Before(f.started.Add(-FreshSkew))) {
		return Result{}, ErrNotFresh
	}
	email, folded := foldEmail(strings.TrimSpace(a.email))
	if ad, err := mail.ParseAddress(email); !folded || err != nil || ad.Address != email || len(email) > 254 || ad.Name != "" ||
		(a.emailVerified != nil && !*a.emailVerified) || len(a.subject) == 0 || len(a.subject) > 255 {
		return Result{}, ErrEmail
	}
	// The provider's name, as the panel keeps a name: its printable characters (no controls, no bidi), 100 at most
	name := strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, strings.TrimSpace(a.name))
	if r := []rune(name); len(r) > 100 {
		name = string(r[:100])
	}
	if a.groupsErr != nil {
		return Result{}, a.groupsErr
	}
	groups := a.groups
	res := Result{ConnectionID: c.id, AuthTime: authTime}
	var refusal error
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// A sign-in that may link an account (its own link, or the owner's consent for the e-mail's account) takes the
		// SSO coverage's lock before the connection's and the account's, as a connection's change and SSO required's
		// accounts take it: one order, no deadlock
		mayLink := linkAccount != nil
		if !mayLink {
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sso_link_consents k JOIN accounts a ON a.id = k.account_id
			                                           WHERE a.email = $1 AND k.connection_id = $2)`, email, c.id).Scan(&mayLink); err != nil {
				return err
			}
		}
		if mayLink {
			if err := coverageLock(ctx, tx); err != nil {
				return err
			}
		}
		// The connection again, locked: one sign-in's roles at a time, its issuer, mapping and second factor's values
		// as they are now (not as read before the provider's round trips)
		cur, err := loadConn(ctx, tx, `WHERE id = $1 FOR UPDATE`, c.id)
		if err != nil {
			return err
		}
		if cur == nil || cur.issuer != issuer || cur.kind != c.kind {
			refusal = ErrConnectionGone
			return nil
		}
		if cur.closed { // its company closed during the sign-in
			refusal = ErrClosed
			return nil
		}
		c = cur
		res.Proven = slices.ContainsFunc(a.amr, func(v string) bool { return slices.Contains(c.mfaAmr, v) }) ||
			(a.acr != "" && slices.Contains(c.mfaAcr, a.acr))
		// The e-mail's domain, approved for this very connection
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sso_domains WHERE domain = $1 AND connection_id = $2 AND approved_at IS NOT NULL)`,
			emailDomain(email), c.id).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			refusal = ErrEmail
			return nil
		}
		// An invitation's sign-in (v1.5, part 44d-3): the invitation still good, of this connection's company (its own),
		// the provider's e-mail its; then the account of SSO's is made though the groups give it no role, and kept while
		// an employee is bound to it (it is accepted as any invitation is, signed in)
		// (Shared, the employee then the invitation, as an invitation taken or an employee removed lock them: the check
		// holds until the account is made.) A sign-in through the company's own connection not started at the page, a
		// good invitation of the provider's e-mail waiting, is an invitation's too: the account made at the page, not
		// accepted yet (its TOTP not set up, its session gone, another device), signs in again to accept it
		const good = `FROM employees e JOIN employee_invitations i ON i.employee_id = e.id AND i.company_id = e.company_id
		                JOIN companies co ON co.id = i.company_id
		              WHERE i.company_id::text = $1 AND i.expires_at > $2 AND lower(trim(e.email)) = i.email
		                AND e.left_on IS NULL AND co.closed_at IS NULL`
		invited := "" // the employee of the invitation the sign-in is for
		if f.invitation != nil {
			var inviteEmail string
			err := tx.QueryRow(ctx, `SELECT i.email `+good+` AND i.employee_id::text = $3 FOR SHARE OF e, i`, c.company, now, *f.invitation).Scan(&inviteEmail)
			if errors.Is(err, pgx.ErrNoRows) {
				refusal = ErrInvitation
				return nil
			} else if err != nil {
				return err
			}
			if inviteEmail != email {
				// In the server's log only: the company's is every member's, and names its employees by id alone
				refusal = ErrInvitationEmail
				_, err := audit.Append(ctx, tx, audit.ServerChain, "", "system", "sso.refused", map[string]any{"connection": c.name,
					"connection_id": c.id, "subject": a.subject, "email": email, "invitation": *f.invitation, "why": ErrInvitationEmail.Error()})
				return err
			}
			invited = *f.invitation
		} else if c.company != "" {
			err := tx.QueryRow(ctx, `SELECT i.employee_id::text `+good+` AND i.email = $3 ORDER BY i.employee_id LIMIT 1 FOR SHARE OF e, i`,
				c.company, now, email).Scan(&invited)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		// employeeOnly says an account is no member of the connection's company and an employee's there, or no member of
		// any (an employee's elsewhere, one of a passkey alone, one left with no role): its company's entries leave its
		// e-mail and subject out (v1.5, part 44d: the company's log is every member's, and names the employees by id
		// alone; the server's has them)
		employeeOnly := func(account string) (bool, error) {
			if account == "" || c.company == "" {
				return false, nil
			}
			var yes bool
			err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM memberships WHERE account_id::text = $1 AND company_id::text = $2)
			                           AND (NOT EXISTS (SELECT 1 FROM memberships WHERE account_id::text = $1)
			                                OR EXISTS (SELECT 1 FROM employee_accounts WHERE account_id::text = $1 AND company_id::text = $2))`,
				account, c.company).Scan(&yes)
			return yes, err
		}
		// a refusal worth the company's notice, kept; accounts the ones it concerns
		refused := func(why error, d map[string]any, accounts ...string) error {
			refusal = why
			d["connection"], d["connection_id"], d["subject"], d["email"], d["why"] = c.name, c.id, a.subject, email, why.Error()
			if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "system", "sso.refused", d); err != nil {
				return err
			}
			if c.company == "" {
				return nil
			}
			cd := d
			for _, account := range accounts {
				if only, err := employeeOnly(account); err != nil {
					return err
				} else if only {
					cd = maps.Clone(d)
					delete(cd, "email")
					delete(cd, "subject")
					cd["employee_account"] = true
					break
				}
			}
			_, err := audit.Append(ctx, tx, audit.CompanyChain(c.company), c.company, "system", "sso.refused", cd)
			return err
		}
		give, covered := c.roles(groups)
		var accountID string
		var disabled bool
		err = tx.QueryRow(ctx, `SELECT i.account_id, a.disabled FROM sso_identities i JOIN accounts a ON a.id = i.account_id
		                        WHERE i.connection_id = $1 AND i.issuer = $2 AND i.subject = $3`, c.id, c.issuer, a.subject).Scan(&accountID, &disabled)
		made, relinked := false, false
		linked := "" // who linked the account by this sign-in: the account itself ("account"), or the owner's consent ("owner")
		var linkDetail map[string]any
		var relinkDetail map[string]any // the owner's consent that let this subject take an account of SSO's
		switch {
		case err == nil && linkAccount != nil:
			// A link, by a provider's account that is another account's already (or this one's, linked since)
			return refused(ErrLinkTaken, map[string]any{"account": *linkAccount, "taken_by": accountID}, *linkAccount, accountID)
		case errors.Is(err, pgx.ErrNoRows):
			var existing string
			var isSSO, alone bool
			var conn *string
			err := tx.QueryRow(ctx, `SELECT id, sso, sso_connection::text, disabled, passkey_only FROM accounts WHERE email = $1 FOR UPDATE`, email).
				Scan(&existing, &isSSO, &conn, &disabled, &alone)
			if err == nil && alone {
				// An employee's account of a passkey alone (v1.5, part 44d-2) is no SSO account: a provider takes none over
				return refused(ErrAccountExists, map[string]any{}, existing) // as another account's: nothing of it told the company
			}
			// The owner's consent: for this connection, its provider the same as then (an issuer changed since is another
			// provider), not past its time, its owner still the server's; for an account not disabled. One given after
			// mayLink was read counts from the next sign-in (the coverage's lock wasn't taken first)
			var consent *struct {
				by string
				at time.Time
			}
			if err == nil && !disabled && linkAccount == nil && mayLink {
				var by string
				var at time.Time
				err := tx.QueryRow(ctx, `SELECT k.given_by::text, k.given_at FROM sso_link_consents k JOIN accounts o ON o.id = k.given_by
				                         WHERE k.account_id = $1 AND k.connection_id = $2 AND k.issuer = $3 AND k.expires_at > $4
				                           AND o.is_owner AND NOT o.disabled`, existing, c.id, c.issuer, now).Scan(&by, &at)
				if err == nil {
					consent = &struct {
						by string
						at time.Time
					}{by, at}
				} else if !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
			}
			switch {
			case linkAccount != nil && (err != nil || existing != *linkAccount):
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
				// The provider's e-mail isn't the account's
				return refused(ErrLinkEmail, map[string]any{"account": *linkAccount}, *linkAccount)
			case linkAccount != nil || (consent != nil && !isSSO):
				// The account itself, signed in, links it; or the owner consented
				accountID, linked = existing, "account"
				if consent != nil {
					linked = "owner"
					linkDetail = map[string]any{"allowed_by": consent.by, "allowed_at": consent.at.UTC()}
				}
				if err := link(ctx, tx, c, accountID, a.subject, now); err != nil {
					return err
				}
			case errors.Is(err, pgx.ErrNoRows):
				if len(give) == 0 && invited == "" {
					refusal = ErrNoRole
					return nil
				}
				if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, name, sso, sso_connection) VALUES ($1, $2, true, $3) RETURNING id`,
					email, name, c.id).Scan(&accountID); err != nil {
					return err
				}
				made = true
			case err != nil:
				return err
			case isSSO && (conn == nil || *conn == c.id):
				// An account of SSO's of this e-mail, of this connection (its issuer changed) or of one removed (made
				// again): linked again, its domain approved for this connection by the owner (again, after either). A
				// disabled one is refused before anything changes: the refusal commits its audit entry
				if disabled {
					return refused(ErrDisabled, map[string]any{"account": existing}, existing)
				}
				// Not one the provider knows under another subject now, though: another person of the e-mail (an address
				// given again, or edited at a provider that lets its people edit it) takes no account over; the owner's
				// consent lets it (the person's account at the provider made again; decided 2026-12-13)
				var known bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sso_identities WHERE account_id = $1 AND connection_id = $2 AND issuer = $3)`,
					existing, c.id, c.issuer).Scan(&known); err != nil {
					return err
				}
				if known && consent == nil {
					return refused(ErrAccountExists, map[string]any{"account": existing, "another_subject": true}, existing)
				}
				accountID, relinked = existing, true
				if _, err := tx.Exec(ctx, `UPDATE accounts SET sso_connection = $2 WHERE id = $1`, accountID, c.id); err != nil {
					return err
				}
				if consent != nil {
					// Taken by this subject: the other's identity goes, the account's sessions, wmanager-sign codes and
					// tokens end, the consent is used
					relinkDetail = map[string]any{"allowed_by": consent.by, "allowed_at": consent.at.UTC()}
					if _, err := tx.Exec(ctx, `DELETE FROM sso_identities WHERE account_id = $1 AND connection_id = $2`, accountID, c.id); err != nil {
						return err
					}
					for _, table := range []string{"sign_codes", "sign_tokens", "sessions", "sso_link_consents"} {
						if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE account_id = $1`, accountID); err != nil {
							return err
						}
					}
				}
			default:
				// Another account of the e-mail: a provider claiming an e-mail takes no account over
				return refused(ErrAccountExists, map[string]any{}, existing)
			}
			if linked == "" { // a link makes its own
				if _, err := tx.Exec(ctx, `INSERT INTO sso_identities (connection_id, issuer, subject, account_id, created_at) VALUES ($1, $2, $3, $4, $5)`,
					c.id, c.issuer, a.subject, accountID, now); err != nil {
					return err
				}
			}
		case err != nil:
			return err
		}
		if disabled { // a disabled account isn't changed, nor removed, nor made again
			return refused(ErrDisabled, map[string]any{"account": accountID}, accountID)
		}
		res.AccountID = accountID
		// The companies this connection gave roles in before (a rule removed since takes them away), with those its
		// rules name now
		rows, err := tx.Query(ctx, `SELECT company_id::text FROM memberships WHERE account_id = $1 AND sso_connection = $2`, accountID, c.id)
		if err != nil {
			return err
		}
		had, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, company := range had {
			if !slices.Contains(covered, company) {
				covered = append(covered, company)
			}
		}
		slices.Sort(covered)
		set, taken, err := setRoles(ctx, tx, accountID, c.id, give, covered)
		if err != nil {
			return err
		}
		var left int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM memberships WHERE account_id = $1`, accountID).Scan(&left); err != nil {
			return err
		}
		// One an employee is bound to (v1.5, part 44d) stays, with no membership; an invitation's too, to be accepted
		var bound bool
		if left == 0 {
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM employee_accounts WHERE account_id = $1)`, accountID).Scan(&bound); err != nil {
				return err
			}
		}
		removed := left == 0 && !bound && invited == ""
		if removed && linked != "" { // not linked, then: the account stays as it was
			return errLinkNoRole
		}
		if removed {
			// An account of SSO's left with no membership goes (committed, then the sign-in refused)
			if _, err := tx.Exec(ctx, `DELETE FROM accounts WHERE id = $1 AND sso`, accountID); err != nil {
				return err
			}
			refusal = ErrNoRole
		}
		res.Linked = linked != ""
		if res.Linked {
			// In the server's audit log and each company the account is a member of (how it signs in changed)
			ld := map[string]any{"connection": c.name, "connection_id": c.id, "subject": a.subject, "email": email, "by": linked}
			for k, v := range linkDetail {
				ld[k] = v
			}
			if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+accountID, "sso.link", ld); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT company_id::text FROM memberships WHERE account_id = $1 ORDER BY 1`, accountID)
			if err != nil {
				return err
			}
			member, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			for _, company := range member {
				if _, err := audit.Append(ctx, tx, audit.CompanyChain(company), company, "account:"+accountID, "sso.link", ld); err != nil {
					return err
				}
			}
		}
		d := map[string]any{"connection": c.name, "connection_id": c.id, "subject": a.subject, "email": email, "made": made,
			"relinked": relinked, "linked": res.Linked, "removed": removed, "given": set, "taken": taken, "provider_mfa": res.Proven}
		if invited != "" {
			d["invitation"] = invited // the employee's
		}
		// An employee's account's entry in its company's log (no member there, an employee's or an invitation's or one
		// left with no role, and no role taken there by this sign-in: v1.3's entry of a role taken keeps its e-mail)
		// without its e-mail and subject; the account of an invitation's is no member anywhere
		ownOnly, err := employeeOnly(accountID)
		if err != nil {
			return err
		}
		for k, v := range relinkDetail { // taken by another subject, by the owner's consent
			d["relink_"+k] = v
		}
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+accountID, "sso.signin", d); err != nil {
			return err
		}
		// Each company the sign-in opens or closes (and a company's connection's own), with its own part only
		for _, company := range covered {
			role, opened := set[company]
			closed := slices.Contains(taken, company)
			if !opened && !closed && company != c.company {
				continue
			}
			cd := map[string]any{"connection": c.name, "connection_id": c.id, "subject": a.subject, "email": email, "made": made,
				"relinked": relinked, "removed": removed, "provider_mfa": res.Proven}
			if opened {
				cd["role"] = role
			}
			if closed {
				cd["taken"] = true
			}
			for k, v := range relinkDetail {
				cd["relink_"+k] = v
			}
			if ownOnly && !closed && company == c.company {
				delete(cd, "email")
				delete(cd, "subject")
				cd["employee_account"] = true
			}
			if _, err := audit.Append(ctx, tx, audit.CompanyChain(company), company, "account:"+accountID, "sso.signin", cd); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, errLinkNoRole) {
		return Result{}, ErrNoRole
	}
	if err != nil {
		return Result{}, err
	}
	if refusal != nil {
		return Result{}, refusal
	}
	return res, nil
}

// setRoles sets an account's roles in the companies a connection covers: given, changed, taken away; a membership
// set by hand (or by another connection) stays as it is. It returns the roles given and taken, by company.
func setRoles(ctx context.Context, tx pgx.Tx, accountID, connID string, give map[string]*given, covered []string) (map[string]string, []string, error) {
	set := map[string]string{}
	taken := []string{}
	for _, company := range covered {
		// A closed company's memberships stay as they are: the owner's connection's mapping changes none (v1.3,
		// requirement 26c)
		var closed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM companies WHERE id::text = $1 AND closed_at IS NOT NULL)`, company).Scan(&closed); err != nil {
			return nil, nil, err
		}
		if closed {
			continue
		}
		var role string
		var by *string
		err := tx.QueryRow(ctx, `SELECT role, sso_connection::text FROM memberships WHERE account_id = $1 AND company_id = $2 FOR UPDATE`,
			accountID, company).Scan(&role, &by)
		has := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, err
		}
		if has && (by == nil || *by != connID) {
			continue // set by hand, or by another connection: it stays
		}
		g := give[company]
		if g == nil {
			if has {
				if _, err := tx.Exec(ctx, `DELETE FROM memberships WHERE account_id = $1 AND company_id = $2`, accountID, company); err != nil {
					return nil, nil, err
				}
				taken = append(taken, company)
			}
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role, sso_connection) VALUES ($1, $2, $3, $4)
		                           ON CONFLICT (account_id, company_id) DO UPDATE SET role = EXCLUDED.role, sso_connection = EXCLUDED.sso_connection`,
			accountID, company, g.Role, connID); err != nil {
			return nil, nil, err
		}
		if g.Role == RolePerson {
			if _, err := tx.Exec(ctx, `INSERT INTO member_rights (account_id, company_id, groups, computers, rights, right_groups) VALUES ($1, $2, $3, '{}', $4, $5)
			                           ON CONFLICT (account_id, company_id) DO UPDATE SET groups = EXCLUDED.groups, computers = '{}', rights = EXCLUDED.rights,
			                           right_groups = EXCLUDED.right_groups`,
				accountID, company, g.Units, g.Rights, g.RightUnits); err != nil {
				return nil, nil, err
			}
		} else if _, err := tx.Exec(ctx, `DELETE FROM member_rights WHERE account_id = $1 AND company_id = $2`, accountID, company); err != nil {
			return nil, nil, err
		}
		set[company] = g.Role
	}
	return set, taken, nil
}
