// Package sso is SSO for the panel (v1.3, requirement 20; docs/v1.3.md "20 SSO for the panel"): the connections to
// the companies' providers and the owner's, the e-mail domains each signs in, and (in parts to come) the sign-in
// through them.
package sso

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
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
	Name        string
	Issuer      string
	ClientID    string
	GroupsClaim string
	MFAAmr      []string
	MFAAcr      []string
	Mapping     []Rule
	SetAt       time.Time
}

// Form is a connection as its administrators set it: an empty secret keeps the one kept.
type Form struct {
	Name, Issuer, ClientID, ClientSecret, GroupsClaim string
	MFAAmr, MFAAcr                                    []string
	Mapping                                           []Rule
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
	if !printable(f.Name, 100) {
		return f, &BadError{Field: "name"}
	}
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
		units := []string{}
		for _, g := range r.Units {
			if g = strings.TrimSpace(g); g == "" {
				continue
			}
			if !printable(g, 100) {
				return f, &BadError{Field: "mapping"}
			}
			units = append(units, g)
		}
		r.Units = slices.Compact(slices.Sorted(slices.Values(units)))
		r.Rights = slices.Compact(slices.Sorted(slices.Values(r.Rights)))
		if slices.ContainsFunc(r.Rights, func(x string) bool { return !slices.Contains(statements.ServerRights, x) }) ||
			(r.Role == RoleAdmin && (len(r.Units) > 0 || len(r.Rights) > 0)) {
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

// Discover reads an issuer's discovery (its issuer the one given, as OIDC says) through the client (safehttp.Guard:
// public addresses only, unless the server allows private ones).
func Discover(ctx context.Context, client *http.Client, issuer string) (*oidc.Provider, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return oidc.NewProvider(oidc.ClientContext(ctx, client), issuer)
}

// Set sets a company's connection (companyID) or the owner's ("" ), for one of the company's administrators or the
// owner: its issuer's discovery read first, through client; its secret kept when the form leaves it empty (it must
// be given the first time). In the company's audit log, or the server's (sso.connection.set: never the secret).
func Set(ctx context.Context, s *store.Store, client *http.Client, accountID, companyID string, f Form, now time.Time) error {
	owner := companyID == ""
	companies := map[string]bool{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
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
	if _, err := Discover(ctx, client, f.Issuer); err != nil {
		return &BadError{Field: "discovery", Err: err}
	}
	mapping, err := json.Marshal(f.Mapping)
	if err != nil {
		return err
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var company any
		if !owner {
			company = companyID
		}
		var tag pgconn.CommandTag
		var err error
		if f.ClientSecret == "" { // the secret kept: there must be one
			tag, err = tx.Exec(ctx, `UPDATE sso_connections SET name = $2, issuer = $3, client_id = $4, groups_claim = $5, mfa_amr = $6,
			                                                  mfa_acr = $7, mapping = $8, set_at = $9, set_by = $10
			                         WHERE company_id IS NOT DISTINCT FROM $1`,
				company, f.Name, f.Issuer, f.ClientID, f.GroupsClaim, f.MFAAmr, f.MFAAcr, string(mapping), now, accountID)
			if err == nil && tag.RowsAffected() == 0 {
				return &BadError{Field: "client_secret"}
			}
		} else {
			// The owner's (company NULL) has no unique key ON CONFLICT names: its row is changed or made by hand
			tag, err = tx.Exec(ctx, `UPDATE sso_connections SET name = $2, issuer = $3, client_id = $4, client_secret = $5, groups_claim = $6,
			                                                  mfa_amr = $7, mfa_acr = $8, mapping = $9, set_at = $10, set_by = $11
			                         WHERE company_id IS NOT DISTINCT FROM $1`,
				company, f.Name, f.Issuer, f.ClientID, f.ClientSecret, f.GroupsClaim, f.MFAAmr, f.MFAAcr, string(mapping), now, accountID)
			if err == nil && tag.RowsAffected() == 0 {
				_, err = tx.Exec(ctx, `INSERT INTO sso_connections (company_id, name, issuer, client_id, client_secret, groups_claim, mfa_amr, mfa_acr,
				                                                    mapping, set_at, set_by)
				                       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
					company, f.Name, f.Issuer, f.ClientID, f.ClientSecret, f.GroupsClaim, f.MFAAmr, f.MFAAcr, string(mapping), now, accountID)
			}
		}
		if err != nil {
			return err
		}
		return appendAudit(ctx, tx, accountID, companyID, "sso.connection.set", map[string]any{"name": f.Name, "issuer": f.Issuer,
			"client_id": f.ClientID, "secret_changed": f.ClientSecret != "", "groups_claim": f.GroupsClaim, "mfa_amr": f.MFAAmr,
			"mfa_acr": f.MFAAcr, "mapping": f.Mapping})
	})
}

// Remove removes a company's connection or the owner's, its domains with it. In the audit log (sso.connection.remove).
func Remove(ctx context.Context, s *store.Store, accountID, companyID string) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var company any
		if companyID != "" {
			company = companyID
		}
		tag, err := tx.Exec(ctx, `DELETE FROM sso_connections WHERE company_id IS NOT DISTINCT FROM $1`, company)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNone
		}
		return appendAudit(ctx, tx, accountID, companyID, "sso.connection.remove", map[string]any{})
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
		err := tx.QueryRow(ctx, `SELECT id, company_id, name, issuer, client_id, groups_claim, mfa_amr, mfa_acr, mapping, set_at
		                         FROM sso_connections WHERE company_id IS NOT DISTINCT FROM $1`, company).
			Scan(&v.ID, &cid, &v.Name, &v.Issuer, &v.ClientID, &v.GroupsClaim, &v.MFAAmr, &v.MFAAcr, &mapping, &v.SetAt)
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
func RemoveDomain(ctx context.Context, s *store.Store, accountID, companyID, domain string) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var company any
		if companyID != "" {
			company = companyID
		}
		tag, err := tx.Exec(ctx, `DELETE FROM sso_domains d USING sso_connections c
		                          WHERE d.domain = $2 AND c.id = d.connection_id AND c.company_id IS NOT DISTINCT FROM $1`, company, domain)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNone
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
		err := tx.QueryRow(ctx, `UPDATE sso_domains d SET approved_at = $2, approved_by = $3 FROM sso_connections c
		                         WHERE d.domain = $1 AND c.id = d.connection_id AND d.approved_at IS NULL RETURNING c.company_id::text`,
			domain, now, accountID).Scan(&company)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNone
		} else if err != nil {
			return err
		}
		d := map[string]any{"domain": domain}
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+accountID, "sso.domain.approve", d); err != nil {
			return err
		}
		if company != nil {
			_, err = audit.Append(ctx, tx, audit.CompanyChain(*company), *company, "account:"+accountID, "sso.domain.approve", d)
		}
		return err
	})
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
