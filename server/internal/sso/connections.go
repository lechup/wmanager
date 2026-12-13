// Package sso is SSO for the panel (v1.3, requirement 20; docs/v1.3.md "20 SSO for the panel"): the connections to
// the companies' providers and the owner's, the e-mail domains each signs in, and (in parts to come) the sign-in
// through them.
package sso

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// Errors.
var (
	// ErrNotAdmin is an account that isn't an administrator of the company; ErrNotOwner one that isn't the owner.
	ErrNotAdmin = chains.ErrNotAdmin
	ErrNotOwner = accounts.ErrNotOwner
	// ErrNone is a connection or a domain there isn't.
	ErrNone = errors.New("sso: no such connection or domain")
	// ErrTaken is a domain another connection has asked for (each domain one connection's).
	ErrTaken = errors.New("sso: a domain another connection has")
	// ErrNoConnection is a domain asked for by a company without a connection.
	ErrNoConnection = errors.New("sso: the company has no connection")
)

// BadError is a field of a connection refused: "name", "issuer", "client_id", "client_secret", "groups_claim", "mfa",
// "mapping", "domain", or "discovery" (the issuer's discovery couldn't be read: Err says why).
type BadError struct {
	Field string
	Err   error
}

func (e *BadError) Error() string {
	if e.Err != nil {
		return "sso: " + e.Field + ": " + e.Err.Error()
	}
	return "sso: " + e.Field
}

func (e *BadError) Unwrap() error { return e.Err }

// Roles a mapping gives: a company's administrator, or a person with rights in units.
const (
	RoleAdmin  = accounts.RoleAdmin
	RolePerson = accounts.RolePerson
)

// MaxRules is the most rules of a mapping.
const MaxRules = 50

// Rule maps a group (or an application's role) of the provider to a role: in the connection's company, or (the
// owner's connection) in the company it names; a person's units (the state's groups, none: all) and rights.
type Rule struct {
	Group   string   `json:"group"`
	Company string   `json:"company,omitzero"` // the owner's connection's
	Role    string   `json:"role"`
	Units   []string `json:"units,omitzero"`
	Rights  []string `json:"rights,omitzero"`
}

// Connection is a connection as the panel shows it: never its secret.
type Connection struct {
	ID          string
	CompanyID   string // "": the owner's
	Kind        string // KindOIDC or KindSAML
	Name        string
	Issuer      string // OIDC's issuer, or the SAML identity provider's entity id
	ClientID    string // OIDC's
	GroupsClaim string // the claim, or the SAML attribute, of the groups
	MFAAmr      []string
	MFAAcr      []string // acr values, or SAML's AuthnContextClassRef values
	Mapping     []Rule
	SetAt       time.Time
	// SAML's: the metadata's address ("" pasted), when it was read, its SHA-256; the attribute of the e-mail ("" the
	// NameID)
	MetadataURL    string
	MetadataReadAt *time.Time
	MetadataSHA256 string
	EmailAttribute string
}

// Form is a connection as its administrators set it: an empty secret keeps the one kept. A SAML connection's
// metadata is pasted (MetadataXML), or read from its address (MetadataURL) when the address is new or Reread asks; with
// neither, the metadata kept stays.
type Form struct {
	Kind                                              string // "": OIDC
	Name, Issuer, ClientID, ClientSecret, GroupsClaim string
	MFAAmr, MFAAcr                                    []string
	Mapping                                           []Rule
	MetadataXML, MetadataURL, EmailAttribute          string
	Reread                                            bool
}

// Domain is an e-mail domain a connection signs in, once the owner approved it.
type Domain struct {
	Domain       string
	ConnectionID string
	CompanyID    string // "": the owner's connection
	CompanyName  string
	AskedAt      time.Time
	ApprovedAt   *time.Time
}

// printable says whether s is one line of printable characters, of n at most (and at least one).
func printable(s string, n int) bool {
	return len([]rune(s)) >= 1 && len([]rune(s)) <= n && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// values cleans a list of amr or acr values: each printable, at most 10.
func values(vs []string) ([]string, bool) {
	out := []string{}
	for _, v := range vs {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if !printable(v, 200) {
			return nil, false
		}
		out = append(out, v)
	}
	out = append([]string{}, slices.Compact(slices.Sorted(slices.Values(out)))...) // none: an empty list, not NULL
	return out, len(out) <= 10
}

// check checks a form, for a company's connection (owner false) or the owner's: the companies a rule may name are
// known by the caller (companies, the owner's only).
func check(f Form, owner bool, companies map[string]bool) (Form, error) {
	f.Name, f.Issuer, f.ClientID, f.GroupsClaim = strings.TrimSpace(f.Name), strings.TrimSpace(f.Issuer), strings.TrimSpace(f.ClientID),
		strings.TrimSpace(f.GroupsClaim)
	f.MetadataXML, f.MetadataURL, f.EmailAttribute = strings.TrimSpace(f.MetadataXML), strings.TrimSpace(f.MetadataURL), strings.TrimSpace(f.EmailAttribute)
	if f.Kind == "" {
		f.Kind = KindOIDC
	}
	if !printable(f.Name, 100) {
		return f, &BadError{Field: "name"}
	}
	switch f.Kind {
	case KindOIDC:
		u, err := url.Parse(f.Issuer)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(f.Issuer) > 500 {
			return f, &BadError{Field: "issuer"}
		}
		if !printable(f.ClientID, 300) {
			return f, &BadError{Field: "client_id"}
		}
		if f.ClientSecret != "" && !printable(f.ClientSecret, 2000) {
			return f, &BadError{Field: "client_secret"}
		}
		f.MetadataXML, f.MetadataURL, f.EmailAttribute, f.Reread = "", "", "", false
	case KindSAML:
		// The issuer is the metadata's entity id; no client, no amr
		f.Issuer, f.ClientID, f.ClientSecret, f.MFAAmr = "", "", "", nil
		if f.MetadataXML != "" && f.MetadataURL != "" {
			return f, &BadError{Field: "metadata", Err: errors.New("paste the metadata or give its address, not both")}
		}
		if f.MetadataURL != "" && !checkMetadataURL(f.MetadataURL) {
			return f, &BadError{Field: "metadata_url"}
		}
		if f.EmailAttribute != "" && (!printable(f.EmailAttribute, 200) || strings.ContainsAny(f.EmailAttribute, " \t")) {
			return f, &BadError{Field: "email_attribute"}
		}
	default:
		return f, &BadError{Field: "kind"}
	}
	if f.GroupsClaim == "" {
		f.GroupsClaim = "groups"
	}
	if !printable(f.GroupsClaim, 100) || strings.ContainsAny(f.GroupsClaim, " \t") {
		return f, &BadError{Field: "groups_claim"}
	}
	var ok1, ok2 bool
	if f.MFAAmr, ok1 = values(f.MFAAmr); !ok1 {
		return f, &BadError{Field: "mfa"}
	}
	if f.MFAAcr, ok2 = values(f.MFAAcr); !ok2 {
		return f, &BadError{Field: "mfa"}
	}
	rules := []Rule{}
	for _, r := range f.Mapping {
		r.Group, r.Company = strings.TrimSpace(r.Group), strings.TrimSpace(r.Company)
		if r.Group == "" && r.Role == "" { // an empty row of the form
			continue
		}
		if !printable(r.Group, 256) || (r.Role != RoleAdmin && r.Role != RolePerson) || (owner != (r.Company != "")) ||
			(owner && !companies[r.Company]) {
			return f, &BadError{Field: "mapping"}
		}
		// A person's units are the state's groups, as a person's rights name them (statements.SetMemberRights): at
		// least one, with at least one right (member_rights has no "all")
		units := []string{}
		for _, g := range r.Units {
			if g = strings.TrimSpace(g); g == "" {
				continue
			}
			if verify.CheckGroupName(g) != nil {
				return f, &BadError{Field: "mapping"}
			}
			if !slices.ContainsFunc(units, func(u string) bool { return strings.EqualFold(u, g) }) {
				units = append(units, g)
			}
		}
		slices.Sort(units)
		r.Units = units
		r.Rights = slices.Compact(slices.Sorted(slices.Values(r.Rights)))
		if slices.ContainsFunc(r.Rights, func(x string) bool { return !slices.Contains(statements.ServerRights, x) }) ||
			(r.Role == RoleAdmin && (len(r.Units) > 0 || len(r.Rights) > 0)) ||
			(r.Role == RolePerson && (len(r.Units) == 0 || len(r.Rights) == 0)) {
			return f, &BadError{Field: "mapping"}
		}
		rules = append(rules, r)
	}
	if len(rules) > MaxRules {
		return f, &BadError{Field: "mapping"}
	}
	f.Mapping = rules
	return f, nil
}

// MaxBody is the most a provider's answer is read to: its discovery, its keys, its token's answer.
const MaxBody = 1 << 20

// ErrTooLong is a provider's answer longer than MaxBody.
var ErrTooLong = errors.New("sso: the provider's answer is too long")

// Limited is a client like c whose answers are read to MaxBody at most (one longer fails), so no provider an
// administrator names fills the server's memory.
func Limited(c *http.Client) *http.Client {
	cc := *c
	base := cc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	cc.Transport = limitTransport{base}
	return &cc
}

type limitTransport struct{ base http.RoundTripper }

func (l limitTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.base.RoundTrip(r)
	if err == nil {
		resp.Body = &limitedBody{rc: resp.Body, left: MaxBody}
	}
	return resp, err
}

type limitedBody struct {
	rc   io.ReadCloser
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.left <= 0 { // past the limit: an answer with more is too long
		var one [1]byte
		if n, err := b.rc.Read(one[:]); n > 0 {
			return 0, ErrTooLong
		} else {
			return 0, err
		}
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *limitedBody) Close() error { return b.rc.Close() }

// httpsURL says whether an endpoint the discovery names is an https:// address with a host.
func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// Discover reads an issuer's discovery through the client (safehttp.Guard: public addresses only, unless the server
// allows private ones; its answers read to MaxBody), its issuer the one given, as OIDC says, and its endpoints
// https://; the provider it gives keeps using that client. Its errors say no more than the answer's status.
func Discover(ctx context.Context, client *http.Client, issuer string) (*oidc.Provider, error) {
	c := Limited(client)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("its discovery answered %d", resp.StatusCode)
	}
	var pc oidc.ProviderConfig
	if err := json.UnmarshalRead(resp.Body, &pc); err != nil {
		if errors.Is(err, ErrTooLong) {
			return nil, ErrTooLong
		}
		return nil, errors.New("its discovery isn't OIDC's JSON")
	}
	if pc.IssuerURL != issuer {
		return nil, errors.New("its discovery names another issuer")
	}
	if !httpsURL(pc.AuthURL) || !httpsURL(pc.TokenURL) || !httpsURL(pc.JWKSURL) || (pc.UserInfoURL != "" && !httpsURL(pc.UserInfoURL)) {
		return nil, errors.New("its discovery's endpoints aren't all https:// addresses")
	}
	return pc.NewProvider(oidc.ClientContext(context.WithoutCancel(ctx), c)), nil
}

// Set sets a company's connection (companyID) or the owner's (""), for one of the company's administrators or the
// owner. OIDC's: its issuer's discovery read first, through client; its secret kept when the form leaves it empty (it
// must be given the first time, and again for another issuer or client). SAML's: its metadata pasted, or read through
// client from its address when the address is new or the form asks it read again (Reread), else the one kept; the
// metadata's entity id is the connection's issuer; a key of the panel's own is made at its first save as SAML's. In
// the company's audit log, or the server's (sso.connection.set: never the secret).
func Set(ctx context.Context, s *store.Store, client *http.Client, accountID, companyID string, f Form, now time.Time) error {
	owner := companyID == ""
	var company any
	if !owner {
		company = companyID
	}
	companies := map[string]bool{}
	keptSAML, keptURL := false, "" // a SAML connection's metadata kept, and its address
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var kind string
		var u *string
		err := tx.QueryRow(ctx, `SELECT kind, saml_metadata_url FROM sso_connections WHERE company_id IS NOT DISTINCT FROM $1`, company).Scan(&kind, &u)
		if err == nil && kind == KindSAML {
			keptSAML = true
			if u != nil {
				keptURL = *u
			}
		} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if owner {
			rows, err := tx.Query(ctx, `SELECT id::text FROM companies`)
			if err != nil {
				return err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			for _, id := range ids {
				companies[id] = true
			}
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if f, err = check(f, owner, companies); err != nil {
		return err
	}
	var raw []byte          // SAML's metadata pasted or read now (nil: the one kept)
	var newKey *samlKeyPair // SAML's key, made before the transaction when there may be none
	switch f.Kind {
	case KindOIDC:
		if _, err := Discover(ctx, client, f.Issuer); err != nil {
			return &BadError{Field: "discovery", Err: err}
		}
	case KindSAML:
		switch {
		case f.MetadataXML != "":
			raw = []byte(f.MetadataXML)
		case f.MetadataURL != "" && (f.Reread || !keptSAML || f.MetadataURL != keptURL):
			if raw, err = fetchMetadata(ctx, client, f.MetadataURL); err != nil {
				return &BadError{Field: "metadata", Err: err}
			}
		case !keptSAML:
			return &BadError{Field: "metadata", Err: errors.New("paste the metadata or give its address")}
		}
		if raw != nil {
			d, err := parseIdP(raw, now)
			if err != nil {
				return &BadError{Field: "metadata", Err: err}
			}
			f.Issuer = d.entityID
		}
		if !keptSAML {
			key, cert, err := newSAMLKey(now)
			if err != nil {
				return err
			}
			newKey = &samlKeyPair{key, cert}
		}
	}
	mapping, err := json.Marshal(f.Mapping)
	if err != nil {
		return err
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		if err := coverageLock(ctx, tx); err != nil {
			return err
		}
		before, err := uncovered(ctx, tx)
		if err != nil {
			return err
		}
		// The connection as it is, locked: one save at a time
		var id, kind, issuer string
		var clientID, metadata, metadataURL *string
		var readAt *time.Time
		var oldRules []byte
		err = tx.QueryRow(ctx, `SELECT id, kind, issuer, client_id, mapping, saml_metadata, saml_metadata_url, saml_read_at FROM sso_connections
		                        WHERE company_id IS NOT DISTINCT FROM $1 FOR UPDATE`, company).
			Scan(&id, &kind, &issuer, &clientID, &oldRules, &metadata, &metadataURL, &readAt)
		exists := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		conflict := `(company_id)`
		if owner {
			conflict = `((true)) WHERE company_id IS NULL`
		}
		d := map[string]any{"kind": f.Kind, "name": f.Name, "groups_claim": f.GroupsClaim, "mfa_acr": f.MFAAcr, "mapping": f.Mapping}
		switch f.Kind {
		case KindOIDC:
			// The secret is given again whenever the issuer or the client changes: one kept never goes to a provider it
			// wasn't given for
			if f.ClientSecret == "" && (!exists || kind != KindOIDC || issuer != f.Issuer || clientID == nil || *clientID != f.ClientID) {
				return &BadError{Field: "client_secret"}
			}
			if f.ClientSecret == "" { // the same issuer and client, its row there and locked: the secret kept
				_, err = tx.Exec(ctx, `UPDATE sso_connections SET name = $2, groups_claim = $3, mfa_amr = $4, mfa_acr = $5, mapping = $6,
				                                                  set_at = $7, set_by = $8 WHERE id = $1`,
					id, f.Name, f.GroupsClaim, f.MFAAmr, f.MFAAcr, string(mapping), now, accountID)
			} else {
				err = tx.QueryRow(ctx, `INSERT INTO sso_connections (company_id, kind, name, issuer, client_id, client_secret, groups_claim, mfa_amr,
				                                                      mfa_acr, mapping, set_at, set_by)
				                         VALUES ($1, 'oidc', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
				                         ON CONFLICT `+conflict+` DO UPDATE SET kind = 'oidc', name = EXCLUDED.name, issuer = EXCLUDED.issuer,
				                           client_id = EXCLUDED.client_id, client_secret = EXCLUDED.client_secret, groups_claim = EXCLUDED.groups_claim,
				                           mfa_amr = EXCLUDED.mfa_amr, mfa_acr = EXCLUDED.mfa_acr, mapping = EXCLUDED.mapping, saml_metadata = NULL,
				                           saml_metadata_url = NULL, saml_read_at = NULL, email_attribute = NULL, set_at = EXCLUDED.set_at,
				                           set_by = EXCLUDED.set_by
				                         RETURNING id`,
					company, f.Name, f.Issuer, f.ClientID, f.ClientSecret, f.GroupsClaim, f.MFAAmr, f.MFAAcr, string(mapping), now, accountID).Scan(&id)
			}
			if err != nil {
				return err
			}
			// No key of SAML's for an OIDC connection
			if _, err := tx.Exec(ctx, `DELETE FROM sso_saml_keys WHERE connection_id = $1`, id); err != nil {
				return err
			}
			d["issuer"], d["client_id"], d["secret_changed"], d["mfa_amr"] = f.Issuer, f.ClientID, f.ClientSecret != "", f.MFAAmr
		case KindSAML:
			md, at := string(raw), now
			if raw == nil { // the metadata kept: as it is now (changed meanwhile to OIDC's, there is none)
				if !exists || kind != KindSAML || metadata == nil || readAt == nil {
					return &BadError{Field: "metadata", Err: errors.New("paste the metadata or give its address")}
				}
				// Read from another address meanwhile (another administrator's save): its address and metadata go
				// together, so this save, judged by the address before, is refused
				cur := ""
				if metadataURL != nil {
					cur = *metadataURL
				}
				if cur != keptURL {
					return &BadError{Field: "metadata", Err: errors.New("the metadata was read from another address meanwhile: save again")}
				}
				md, at, f.Issuer = *metadata, *readAt, issuer
			}
			if err := tx.QueryRow(ctx, `INSERT INTO sso_connections (company_id, kind, name, issuer, groups_claim, mfa_acr, mapping, saml_metadata,
			                                                          saml_metadata_url, saml_read_at, email_attribute, set_at, set_by)
			                             VALUES ($1, 'saml', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			                             ON CONFLICT `+conflict+` DO UPDATE SET kind = 'saml', name = EXCLUDED.name, issuer = EXCLUDED.issuer,
			                               client_id = NULL, client_secret = NULL, groups_claim = EXCLUDED.groups_claim, mfa_amr = '{}',
			                               mfa_acr = EXCLUDED.mfa_acr, mapping = EXCLUDED.mapping, saml_metadata = EXCLUDED.saml_metadata,
			                               saml_metadata_url = EXCLUDED.saml_metadata_url, saml_read_at = EXCLUDED.saml_read_at,
			                               email_attribute = EXCLUDED.email_attribute, set_at = EXCLUDED.set_at, set_by = EXCLUDED.set_by
			                             RETURNING id`,
				company, f.Name, f.Issuer, f.GroupsClaim, f.MFAAcr, string(mapping), md, nullable(f.MetadataURL), at, nullable(f.EmailAttribute),
				now, accountID).Scan(&id); err != nil {
				return err
			}
			if err := ensureSAMLKey(ctx, tx, id, newKey, now); err != nil {
				return err
			}
			d["issuer"], d["metadata_url"], d["metadata_sha256"], d["metadata_read"], d["email_attribute"] = f.Issuer, f.MetadataURL,
				metadataHash([]byte(md)), raw != nil, f.EmailAttribute
		}
		// Another issuer (or kind) is another provider: a company's domains wait for the owner's approval again (the
		// owner's own are theirs to approve), and the sessions the old one signed in end
		changed := exists && (issuer != f.Issuer || kind != f.Kind)
		if changed && !owner {
			tag, err := tx.Exec(ctx, `UPDATE sso_domains SET approved_at = NULL, approved_by = NULL WHERE connection_id = $1 AND approved_at IS NOT NULL`, id)
			if err != nil {
				return err
			}
			d["domains_to_approve_again"] = tag.RowsAffected()
		}
		if changed {
			n, err := endSessions(ctx, tx, `a.sso_connection = $1`, id)
			if err != nil {
				return err
			}
			d["sessions_ended"] = n
		}
		// Another kind is another provider even with the same issuer (Keycloak's SAML entity id is its realm's OIDC
		// issuer): its identities (a SAML NameID isn't an OIDC subject) and the owner's consents to link go, as an
		// issuer changed leaves them unmatched; the accounts of SSO's are linked again by their e-mail, in a domain
		// approved again
		if exists && kind != f.Kind {
			for _, table := range []string{"sso_identities", "sso_link_consents"} {
				if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE connection_id = $1`, id); err != nil {
					return err
				}
			}
		}
		// Another issuer sends the domains back to the owner's approval, and the owner's rules may leave a company: a
		// company that requires SSO keeps a connection that signs it in
		if err := keepCovered(ctx, tx, before, owner, accountID, now); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, accountID, companyID, "sso.connection.set", d); err != nil {
			return err
		}
		if !owner {
			return nil
		}
		// The owner's: each company its rules name (now or before) sees its own in its audit log
		var old []Rule
		_ = json.Unmarshal(oldRules, &old)
		return ownerMapping(ctx, tx, accountID, old, f.Mapping)
	})
}

// Reread reads a SAML connection's metadata again from its address (the provider changed its keys), the rest as it
// is: as Set, in the audit log. ErrNone without a SAML connection read from an address.
func Reread(ctx context.Context, s *store.Store, client *http.Client, accountID, companyID string, now time.Time) error {
	c, _, err := Get(ctx, s, accountID, companyID)
	if err != nil {
		return err
	}
	if c == nil || c.Kind != KindSAML || c.MetadataURL == "" {
		return ErrNone
	}
	return Set(ctx, s, client, accountID, companyID, Form{Kind: KindSAML, Name: c.Name, GroupsClaim: c.GroupsClaim, MFAAcr: c.MFAAcr,
		Mapping: c.Mapping, MetadataURL: c.MetadataURL, EmailAttribute: c.EmailAttribute, Reread: true}, now)
}

// ownerMapping appends to each company the owner's connection's rules name (before or now) its own rules, when they
// changed (sso.owner.mapping): its administrators see who of the owner's team comes in, and how.
func ownerMapping(ctx context.Context, tx pgx.Tx, accountID string, before, after []Rule) error {
	of := func(rules []Rule, company string) []Rule {
		out := []Rule{}
		for _, r := range rules {
			if r.Company == company {
				out = append(out, r)
			}
		}
		return out
	}
	companies := map[string]bool{}
	for _, r := range append(slices.Clone(before), after...) {
		companies[r.Company] = true
	}
	for _, company := range slices.Sorted(maps.Keys(companies)) {
		b, a := of(before, company), of(after, company)
		bj, _ := json.Marshal(b)
		aj, _ := json.Marshal(a)
		if string(bj) == string(aj) {
			continue
		}
		if _, err := audit.Append(ctx, tx, audit.CompanyChain(company), company, "account:"+accountID, "sso.owner.mapping",
			map[string]any{"rules": a}); err != nil {
			return err
		}
	}
	return nil
}

// Remove removes a company's connection or the owner's, its domains with it. In the audit log (sso.connection.remove).
func Remove(ctx context.Context, s *store.Store, accountID, companyID string, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var company any
		if companyID != "" {
			company = companyID
		}
		if err := coverageLock(ctx, tx); err != nil {
			return err
		}
		before, err := uncovered(ctx, tx)
		if err != nil {
			return err
		}
		// Its sessions go with it (cascading), and its accounts' wmanager-sign codes and tokens here
		if _, err := endSessions(ctx, tx, `a.sso_connection = (SELECT id FROM sso_connections WHERE company_id IS NOT DISTINCT FROM $1)`, company); err != nil {
			return err
		}
		var rules []byte
		var ds []string
		err = tx.QueryRow(ctx, `DELETE FROM sso_connections c WHERE company_id IS NOT DISTINCT FROM $1
		                         RETURNING mapping, ARRAY(SELECT domain FROM sso_domains d WHERE d.connection_id = c.id ORDER BY domain)`, company).
			Scan(&rules, &ds)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNone
		} else if err != nil {
			return err
		}
		// A company that requires SSO keeps a connection that signs it in (the owner's naming it would do)
		if err := keepCovered(ctx, tx, before, companyID == "", accountID, now); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, accountID, companyID, "sso.connection.remove", map[string]any{"domains": ds}); err != nil {
			return err
		}
		if companyID != "" {
			return nil
		}
		var old []Rule
		_ = json.Unmarshal(rules, &old)
		return ownerMapping(ctx, tx, accountID, old, nil)
	})
}

// Get is a company's connection ("" the owner's), nil when it has none, and its domains.
func Get(ctx context.Context, s *store.Store, accountID, companyID string) (*Connection, []Domain, error) {
	var c *Connection
	var ds []Domain
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var company any
		if companyID != "" {
			company = companyID
		}
		var v Connection
		var mapping []byte
		var cid *string
		err := tx.QueryRow(ctx, `SELECT id, company_id, kind, name, issuer, coalesce(client_id, ''), groups_claim, mfa_amr, mfa_acr, mapping, set_at,
		                                coalesce(saml_metadata_url, ''), saml_read_at, coalesce(encode(sha256(convert_to(saml_metadata, 'UTF8')), 'hex'), ''),
		                                coalesce(email_attribute, '')
		                         FROM sso_connections WHERE company_id IS NOT DISTINCT FROM $1`, company).
			Scan(&v.ID, &cid, &v.Kind, &v.Name, &v.Issuer, &v.ClientID, &v.GroupsClaim, &v.MFAAmr, &v.MFAAcr, &mapping, &v.SetAt,
				&v.MetadataURL, &v.MetadataReadAt, &v.MetadataSHA256, &v.EmailAttribute)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		if cid != nil {
			v.CompanyID = *cid
		}
		if err := json.Unmarshal(mapping, &v.Mapping); err != nil {
			return err
		}
		c = &v
		ds, err = domains(ctx, tx, `WHERE d.connection_id = $1`, v.ID)
		return err
	})
	return c, ds, err
}

// domains lists the domains a WHERE chooses (d: sso_domains), the oldest asked first.
func domains(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]Domain, error) {
	rows, err := tx.Query(ctx, `SELECT d.domain, d.connection_id, coalesce(c.company_id::text, ''), coalesce(co.name, ''), d.asked_at, d.approved_at
	                            FROM sso_domains d JOIN sso_connections c ON c.id = d.connection_id
	                            LEFT JOIN companies co ON co.id = c.company_id `+where+` ORDER BY d.asked_at, d.domain`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Domain, error) {
		var d Domain
		return d, r.Scan(&d.Domain, &d.ConnectionID, &d.CompanyID, &d.CompanyName, &d.AskedAt, &d.ApprovedAt)
	})
}

// checkDomain checks an e-mail domain: a host name of two labels at least, in lower case.
func checkDomain(d string) (string, error) {
	d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "@")))
	labels := strings.Split(d, ".")
	if len(d) < 3 || len(d) > 253 || len(labels) < 2 {
		return "", &BadError{Field: "domain"}
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") ||
			strings.ContainsFunc(l, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') }) {
			return "", &BadError{Field: "domain"}
		}
	}
	return d, nil
}

// AskDomain asks for an e-mail domain for a company's connection ("" the owner's): the owner approves it before it
// signs anyone in; a domain another connection has is refused (ErrTaken). In the audit log (sso.domain.ask).
func AskDomain(ctx context.Context, s *store.Store, accountID, companyID, domain string, now time.Time) error {
	domain, err := checkDomain(domain)
	if err != nil {
		return err
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var company any
		if companyID != "" {
			company = companyID
		}
		var id string
		if err := tx.QueryRow(ctx, `SELECT id FROM sso_connections WHERE company_id IS NOT DISTINCT FROM $1`, company).Scan(&id); errors.Is(err, pgx.ErrNoRows) {
			return ErrNoConnection
		} else if err != nil {
			return err
		}
		// The owner's own asking needs no approval of theirs
		var approved any
		if companyID == "" {
			approved = now
		}
		tag, err := tx.Exec(ctx, `INSERT INTO sso_domains (domain, connection_id, asked_at, asked_by, approved_at, approved_by)
		                          VALUES ($1, $2, $3, $4, $5, CASE WHEN $5::timestamptz IS NULL THEN NULL ELSE $4::uuid END)
		                          ON CONFLICT (domain) DO NOTHING`, domain, id, now, accountID, approved)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrTaken
		}
		return appendAudit(ctx, tx, accountID, companyID, "sso.domain.ask", map[string]any{"domain": domain})
	})
}

// RemoveDomain removes a domain of a company's connection ("" the owner's). In the audit log (sso.domain.remove).
func RemoveDomain(ctx context.Context, s *store.Store, accountID, companyID, domain string, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var company any
		if companyID != "" {
			company = companyID
		}
		if err := coverageLock(ctx, tx); err != nil {
			return err
		}
		before, err := uncovered(ctx, tx)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM sso_domains d USING sso_connections c
		                          WHERE d.domain = $2 AND c.id = d.connection_id AND c.company_id IS NOT DISTINCT FROM $1`, company, domain)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNone
		}
		if err := keepCovered(ctx, tx, before, companyID == "", accountID, now); err != nil {
			return err
		}
		return appendAudit(ctx, tx, accountID, companyID, "sso.domain.remove", map[string]any{"domain": domain})
	})
}

// AllDomains are all the connections' domains, for the owner (to approve).
func AllDomains(ctx context.Context, s *store.Store, accountID string) ([]Domain, error) {
	var ds []Domain
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := accounts.IsOwner(ctx, tx, accountID); err != nil {
			return err
		}
		var err error
		ds, err = domains(ctx, tx, ``)
		return err
	})
	return ds, err
}

// Approve approves a company's domain, for the owner: its connection signs in its addresses from then on. In the
// server's audit log and the company's (sso.domain.approve), so the company's SIEM sees it.
func Approve(ctx context.Context, s *store.Store, accountID, domain string, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := accounts.IsOwner(ctx, tx, accountID); err != nil {
			return err
		}
		var company *string
		var conn string
		err := tx.QueryRow(ctx, `UPDATE sso_domains d SET approved_at = $2, approved_by = $3 FROM sso_connections c
		                         WHERE d.domain = $1 AND c.id = d.connection_id AND d.approved_at IS NULL RETURNING c.company_id::text, c.name`,
			domain, now, accountID).Scan(&company, &conn)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNone
		} else if err != nil {
			return err
		}
		d := map[string]any{"domain": domain, "connection": conn}
		if company != nil {
			d["company"] = *company
		}
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+accountID, "sso.domain.approve", d); err != nil {
			return err
		}
		if company != nil {
			_, err = audit.Append(ctx, tx, audit.CompanyChain(*company), *company, "account:"+accountID, "sso.domain.approve", d)
		}
		return err
	})
}

// Refuse removes any connection's domain, for the owner: one asked for that isn't the company's (another's, the
// owner's team's), or one approved by mistake. In the server's audit log and the company's (sso.domain.refuse).
func Refuse(ctx context.Context, s *store.Store, accountID, domain string, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := accounts.IsOwner(ctx, tx, accountID); err != nil {
			return err
		}
		if err := coverageLock(ctx, tx); err != nil {
			return err
		}
		before, err := uncovered(ctx, tx)
		if err != nil {
			return err
		}
		var company *string
		var conn, connID string
		err = tx.QueryRow(ctx, `DELETE FROM sso_domains d USING sso_connections c WHERE d.domain = $1 AND c.id = d.connection_id
		                         RETURNING c.company_id::text, c.name, c.id`, domain).Scan(&company, &conn, &connID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNone
		} else if err != nil {
			return err
		}
		// The domain's accounts of this connection lose their sessions and wmanager-sign codes and tokens at once
		n, err := endSessions(ctx, tx, `a.sso_connection = $1 AND split_part(a.email, '@', 2) = $2`, connID, domain)
		if err != nil {
			return err
		}
		d := map[string]any{"domain": domain, "connection": conn, "sessions_ended": n}
		if company != nil {
			d["company"] = *company
		}
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+accountID, "sso.domain.refuse", d); err != nil {
			return err
		}
		if company != nil {
			if _, err = audit.Append(ctx, tx, audit.CompanyChain(*company), *company, "account:"+accountID, "sso.domain.refuse", d); err != nil {
				return err
			}
		}
		// The owner's refusal goes, a company it leaves without a connection told
		return keepCovered(ctx, tx, before, true, accountID, now)
	})
}

// OwnerRules are the owner's connection's rules for a company (its name, "" when it has none), for the company's
// administrators: who of the owner's team comes into their company, and how.
func OwnerRules(ctx context.Context, s *store.Store, accountID, companyID string) (string, []Rule, error) {
	var name string
	var out []Rule
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var mapping []byte
		err := tx.QueryRow(ctx, `SELECT name, mapping FROM sso_connections WHERE company_id IS NULL`).Scan(&name, &mapping)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		var rules []Rule
		if err := json.Unmarshal(mapping, &rules); err != nil {
			return err
		}
		for _, r := range rules {
			if r.Company == companyID {
				out = append(out, r)
			}
		}
		return nil
	})
	return name, out, err
}

// endSessions ends the panel's sessions and the wmanager-sign codes and tokens of the accounts a WHERE chooses (a:
// accounts), and returns how many sessions ended. A code still waiting goes too: it would become a token.
func endSessions(ctx context.Context, tx pgx.Tx, where string, args ...any) (int64, error) {
	if _, err := tx.Exec(ctx, `DELETE FROM sign_codes c USING accounts a WHERE c.account_id = a.id AND `+where, args...); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sign_tokens t USING accounts a WHERE t.account_id = a.id AND `+where, args...); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM sessions s USING accounts a WHERE s.account_id = a.id AND `+where, args...)
	return tag.RowsAffected(), err
}

// may checks an account may set the connection: a company's administrator, or the owner for the owner's.
func may(ctx context.Context, tx pgx.Tx, accountID, companyID string) error {
	if companyID == "" {
		return accounts.IsOwner(ctx, tx, accountID)
	}
	role, err := chains.Role(ctx, tx, accountID, companyID)
	if err != nil {
		return err
	}
	if role != RoleAdmin {
		return ErrNotAdmin
	}
	return nil
}

// appendAudit appends an entry to the company's chain, or the server's for the owner's connection.
func appendAudit(ctx context.Context, tx pgx.Tx, accountID, companyID, action string, details map[string]any) error {
	chain, company := audit.ServerChain, ""
	if companyID != "" {
		chain, company = audit.CompanyChain(companyID), companyID
	}
	_, err := audit.Append(ctx, tx, chain, company, "account:"+accountID, action, details)
	if err != nil {
		return fmt.Errorf("sso: the audit log: %w", err)
	}
	return nil
}
