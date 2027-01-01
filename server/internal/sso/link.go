package sso

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// Linking an account of the panel's own (a password and a second factor, e.g. from an invitation) to SSO (v1.3,
// requirement 20a; docs/v1.3.md "20 SSO for the panel"): the account itself, signed in, signs in once through the
// connection of its e-mail's domain (StartLink); or the server's owner consents to link it at its next sign-in through
// that connection, for ConsentLife (Allow; Withdraw takes it back). Linked, it signs in only through the provider: its password, TOTP,
// recovery codes and setup links go, and its sessions and wmanager-sign tokens end. Its passkeys stay (the checks of
// an SSO session's), its memberships too (set by hand: the mapping leaves them as they are). Neither the server's
// owner (a password and a second factor always open the server) nor an account a company keeps for a provider that
// is down is linked.

// ConsentLife is how long the owner's consent to link an account waits for its sign-in.
const ConsentLife = 7 * 24 * time.Hour

// Errors of a link.
var (
	ErrLinkAccount = errors.New("sso: the server's owner, an account kept for a provider that is down, an account of SSO, or a disabled one isn't linked")
	ErrLinkEmail   = errors.New("sso: the provider's e-mail isn't the account's")
	ErrLinkTaken   = errors.New("sso: the provider's account is another account's of the panel")
	ErrLinkOther   = errors.New("sso: the account is a member of another company: an account of a company's connection is that company's only")
)

// errLinkNoRole rolls a link back that would leave the account no membership (an account of SSO with none goes).
var errLinkNoRole = errors.New("sso: a link leaving no membership")

// linkableSQL selects an account that may be linked ($1 its id): not the owner, not of SSO, not disabled, not kept by
// a company for a provider that is down.
const linkableSQL = `SELECT a.email FROM accounts a
	WHERE a.id::text = $1 AND NOT a.is_owner AND NOT a.sso AND NOT a.disabled AND NOT a.passkey_only
	  AND NOT EXISTS (SELECT 1 FROM sso_breakglass b WHERE b.account_id = a.id)`

// consentableSQL selects an account the owner may consent to link ($1 its id), locked: one to link, or one of SSO's
// (to be taken by another of the provider's accounts of its e-mail), and its connection.
const consentableSQL = `SELECT a.email, a.sso, a.sso_connection::text FROM accounts a
	WHERE a.id::text = $1 AND NOT a.is_owner AND NOT a.disabled AND NOT a.passkey_only
	  AND NOT EXISTS (SELECT 1 FROM sso_breakglass b WHERE b.account_id = a.id)
	FOR UPDATE`

// connOfEmail selects the connection whose approved domain the e-mail ($1) is in, and whether the account ($2) is a
// member of a company other than the connection's (a company's connection's account is that company's only).
const connOfEmail = `SELECT c.id, c.name, c.issuer,
	       c.company_id IS NOT NULL AND EXISTS (SELECT 1 FROM memberships m WHERE m.account_id::text = $2 AND m.company_id <> c.company_id)
	FROM sso_domains d JOIN sso_connections c ON c.id = d.connection_id
	WHERE d.domain = $1 AND d.approved_at IS NOT NULL`

// Linkable is the connection an account may be linked to (its e-mail's domain's), by id and name; "" when none, or
// when the account isn't one to link (nor to that connection: a member of another company).
func Linkable(ctx context.Context, s *store.Store, accountID string) (id, name string, err error) {
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var email, issuer string
		var other bool
		if err := tx.QueryRow(ctx, linkableSQL, accountID).Scan(&email); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, connOfEmail, emailDomain(email), accountID).Scan(&id, &name, &issuer, &other); err != nil {
			return err
		}
		if other {
			id, name = "", ""
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	return id, name, err
}

// StartLink starts a link by the account itself: a sign-in through the connection of its e-mail's domain, made afresh
// at the provider (a provider's session left in the browser links nothing), whose Finish links it when the provider's
// e-mail is the account's. ErrLinkAccount for an account not to link; ErrNoDomain when no connection signs its e-mail
// in. The caller checks the panel's own second factor is fresh (auth.Service.Fresh).
func StartLink(ctx context.Context, s *store.Store, client *http.Client, accountID, redirect string, now time.Time) (Started, error) {
	var email string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, linkableSQL, accountID).Scan(&email)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Started{}, ErrLinkAccount
	}
	if err != nil {
		return Started{}, err
	}
	return start(ctx, s, client, email, "", redirect, true, kept{linkAccount: accountID}, now)
}

// Allow is the server owner's consent to link an account at its next sign-in through the connection of its e-mail's
// domain, for ConsentLife (given again, from now). For an account of SSO's of that connection (or of one removed), the
// consent lets another of the provider's accounts of its e-mail take it at its next sign-in (the person's account at
// the provider made again; decided 2026-12-13): without it, refused. In the server's audit log (sso.link.allow). It
// returns when the consent ends.
func Allow(ctx context.Context, s *store.Store, byID, accountID string, now time.Time) (time.Time, error) {
	until := now.Add(ConsentLife)
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var owner bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM accounts WHERE id::text = $1 AND is_owner AND NOT disabled)`,
			byID).Scan(&owner); err != nil {
			return err
		}
		if !owner {
			return ErrNotOwner
		}
		var email, connID, connName, issuer string
		var isSSO, other bool
		var ofConn *string
		// The connection locked before the account, as a sign-in locks them (else the two deadlock)
		if err := tx.QueryRow(ctx, `SELECT email FROM accounts WHERE id::text = $1`, accountID).Scan(&email); errors.Is(err, pgx.ErrNoRows) {
			return ErrLinkAccount
		} else if err != nil {
			return err
		}
		if err := lockConnections(ctx, tx, emailDomain(email)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, consentableSQL, accountID).Scan(&email, &isSSO, &ofConn); errors.Is(err, pgx.ErrNoRows) {
			return ErrLinkAccount
		} else if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, connOfEmail, emailDomain(email), accountID).Scan(&connID, &connName, &issuer, &other); errors.Is(err, pgx.ErrNoRows) {
			return ErrNoDomain
		} else if err != nil {
			return err
		}
		if other {
			return ErrLinkOther
		}
		if isSSO && ofConn != nil && *ofConn != connID { // another connection's
			return ErrLinkAccount
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sso_link_consents (account_id, connection_id, issuer, given_by, given_at, expires_at)
		                           VALUES ($1, $2, $3, $4, $5, $6)
		                           ON CONFLICT (account_id) DO UPDATE SET connection_id = EXCLUDED.connection_id, issuer = EXCLUDED.issuer,
		                                                                  given_by = EXCLUDED.given_by, given_at = EXCLUDED.given_at,
		                                                                  expires_at = EXCLUDED.expires_at`,
			accountID, connID, issuer, byID, now, until); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+byID, "sso.link.allow",
			map[string]any{"account": accountID, "email": email, "connection": connName, "connection_id": connID, "until": until.UTC(), "sso": isSSO})
		return err
	})
	return until, err
}

// Withdraw takes the server owner's consent to link an account back (one given by mistake: until it's used or past
// its time, any provider's account of that e-mail takes the account). In the server's audit log (sso.link.withdraw)
// when there was one.
func Withdraw(ctx context.Context, s *store.Store, byID, accountID string) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var owner bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM accounts WHERE id::text = $1 AND is_owner AND NOT disabled)`,
			byID).Scan(&owner); err != nil {
			return err
		}
		if !owner {
			return ErrNotOwner
		}
		var email string
		err := tx.QueryRow(ctx, `DELETE FROM sso_link_consents k USING accounts a WHERE k.account_id::text = $1 AND a.id = k.account_id
		                         RETURNING a.email`, accountID).Scan(&email)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.ServerChain, "", "account:"+byID, "sso.link.withdraw", map[string]any{"account": accountID, "email": email})
		return err
	})
}

// link links an account of the panel's own (locked by the caller) to a connection, the provider's subject its
// identity: the account becomes the connection's, its password, TOTP, recovery codes, setup links, sessions and
// wmanager-sign codes and tokens go, the owner's consent too.
func link(ctx context.Context, tx pgx.Tx, c *conn, accountID, subject string, now time.Time) error {
	// As SSO required's two accounts are set (none of SSO's), one at a time
	if err := coverageLock(ctx, tx); err != nil {
		return err
	}
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (`+linkableSQL+`)`, accountID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrLinkAccount
	}
	if c.company != "" {
		var other bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships WHERE account_id = $1 AND company_id <> $2)`,
			accountID, c.company).Scan(&other); err != nil {
			return err
		}
		if other {
			return ErrLinkOther
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE accounts SET sso = true, sso_connection = $2, password_hash = NULL, totp_secret = NULL,
	                                  totp_last_step = 0, failed_codes = 0, lockouts = 0, locked_until = NULL
	                           WHERE id = $1`, accountID, c.id); err != nil {
		return err
	}
	for _, table := range []string{"recovery_codes", "setup_links", "sign_codes", "sign_tokens", "sessions", "sso_link_consents"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE account_id = $1`, accountID); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO sso_identities (connection_id, issuer, subject, account_id, created_at) VALUES ($1, $2, $3, $4, $5)`,
		c.id, c.issuer, subject, accountID, now)
	return err
}

// The owner's consent at once (v1.3, requirement 20c; decided 2026-12-13): for every account of the panel's own an
// approved domain has (Scope.Domain), or among a company's members (Scope.Company), each as Allow gives it, for its
// e-mail's domain's connection, until its next sign-in through it within ConsentLife. Only the accounts there when
// it is given: one added later needs a consent of its own.

// Scope is the accounts of a consent at once: of an approved domain, or a company's members (one of the two).
type Scope struct{ Domain, Company string }

// AtOnce is how many accounts a scope has to link (Linkable: as Allow would take them) and how many of its accounts
// of the panel's own have a consent (Allowed: as WithdrawAll takes them back).
type AtOnce struct{ Linkable, Allowed int }

// candidatesSQL selects the accounts a consent at once gives a consent to ($1 an approved domain or "", $2 a
// company's id or ""): Allow's (linkable, its e-mail's domain approved, a company's connection's not a member of
// another company), each with its connection, locked.
const candidatesSQL = `SELECT a.id::text, a.email, c.id::text, c.name, c.issuer ` + candidatesFrom + `
	ORDER BY a.email
	FOR UPDATE OF a`

// candidatesFrom is candidatesSQL's accounts.
const candidatesFrom = `FROM accounts a
	JOIN sso_domains d ON d.domain = lower(substring(a.email from '@([^@]*)$')) AND d.approved_at IS NOT NULL
	JOIN sso_connections c ON c.id = d.connection_id
	WHERE NOT a.is_owner AND NOT a.sso AND NOT a.disabled AND NOT a.passkey_only
	  AND NOT EXISTS (SELECT 1 FROM sso_breakglass b WHERE b.account_id = a.id)
	  AND (c.company_id IS NULL OR NOT EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.company_id <> c.company_id))
	  AND ($1 = '' OR d.domain = $1)
	  AND ($2 = '' OR EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.company_id::text = $2))`

// inScope is a scope's accounts ($1 a domain or "", $2 a company's id or ""), any.
const inScope = `($1 = '' OR lower(substring(a.email from '@([^@]*)$')) = $1)
	  AND ($2 = '' OR EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.company_id::text = $2))`

// ErrScope is a consent at once neither for a domain nor for a company (or for both).
var ErrScope = errors.New("sso: a consent at once is for a domain or a company")

// check refuses a scope that isn't one of the two.
func (sc Scope) check() error {
	if (sc.Domain == "") == (sc.Company == "") {
		return ErrScope
	}
	return nil
}

// audit adds the scope to an entry's details: at_once the domain or the company (its id and name).
func (sc Scope) audit(d map[string]any, company string) map[string]any {
	if sc.Domain != "" {
		d["at_once"] = "domain " + sc.Domain
	} else {
		d["at_once"], d["company"], d["company_name"] = "company", sc.Company, company
	}
	return d
}

// lockConnections locks the connections of the approved domain ($1; "" every approved one), before any account a
// consent locks: a sign-in locks its connection, then the account of its e-mail (a consent's row needs its
// connection's key share, so the other order deadlocks).
func lockConnections(ctx context.Context, tx pgx.Tx, domain string) error {
	_, err := tx.Exec(ctx, `SELECT c.id FROM sso_connections c
	                        WHERE EXISTS (SELECT 1 FROM sso_domains d WHERE d.connection_id = c.id AND d.approved_at IS NOT NULL
	                                        AND ($1 = '' OR d.domain = $1))
	                        ORDER BY c.id FOR KEY SHARE`, domain)
	return err
}

// isOwnerTx refuses an account that isn't the server's owner (ErrNotOwner).
func isOwnerTx(ctx context.Context, tx pgx.Tx, byID string) error {
	var owner bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM accounts WHERE id::text = $1 AND is_owner AND NOT disabled)`,
		byID).Scan(&owner); err != nil {
		return err
	}
	if !owner {
		return ErrNotOwner
	}
	return nil
}

// AllowAll is the server owner's consent at once: Allow's for each account of the scope there is to link, each in
// the server's audit log (sso.link.allow, at_once the scope). It returns how many were given (none: 0), and when they
// end.
func AllowAll(ctx context.Context, s *store.Store, byID string, sc Scope, now time.Time) (int, time.Time, error) {
	sc.Domain = strings.ToLower(strings.TrimSpace(sc.Domain))
	if err := sc.check(); err != nil {
		return 0, time.Time{}, err
	}
	until := now.Add(ConsentLife)
	n := 0
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwnerTx(ctx, tx, byID); err != nil {
			return err
		}
		if err := lockConnections(ctx, tx, sc.Domain); err != nil {
			return err
		}
		var company string // the company's name, for the audit log
		if sc.Company != "" {
			if err := tx.QueryRow(ctx, `SELECT name FROM companies WHERE id::text = $1`, sc.Company).Scan(&company); errors.Is(err, pgx.ErrNoRows) {
				return nil // no company: none to give
			} else if err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, candidatesSQL, sc.Domain, sc.Company)
		if err != nil {
			return err
		}
		type cand struct{ id, email, conn, name, issuer string }
		cs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (cand, error) {
			var c cand
			return c, r.Scan(&c.id, &c.email, &c.conn, &c.name, &c.issuer)
		})
		if err != nil {
			return err
		}
		for _, c := range cs {
			if _, err := tx.Exec(ctx, `INSERT INTO sso_link_consents (account_id, connection_id, issuer, given_by, given_at, expires_at)
			                           VALUES ($1, $2, $3, $4, $5, $6)
			                           ON CONFLICT (account_id) DO UPDATE SET connection_id = EXCLUDED.connection_id, issuer = EXCLUDED.issuer,
			                                                                  given_by = EXCLUDED.given_by, given_at = EXCLUDED.given_at,
			                                                                  expires_at = EXCLUDED.expires_at`,
				c.id, c.conn, c.issuer, byID, now, until); err != nil {
				return err
			}
			if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+byID, "sso.link.allow",
				sc.audit(map[string]any{"account": c.id, "email": c.email, "connection": c.name, "connection_id": c.conn,
					"until": until.UTC(), "sso": false}, company)); err != nil {
				return err
			}
		}
		n = len(cs)
		return nil
	})
	return n, until, err
}

// WithdrawAll takes back the server owner's consents of every account of the panel's own of the scope, not past their
// time (Allow's, AllowAll's; an account of SSO's, its consent to be taken by another of the provider's accounts, is
// withdrawn one at a time), each in the server's audit log (sso.link.withdraw, at_once the scope). It returns how many.
func WithdrawAll(ctx context.Context, s *store.Store, byID string, sc Scope, now time.Time) (int, error) {
	sc.Domain = strings.ToLower(strings.TrimSpace(sc.Domain))
	if err := sc.check(); err != nil {
		return 0, err
	}
	n := 0
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwnerTx(ctx, tx, byID); err != nil {
			return err
		}
		var company string
		if sc.Company != "" {
			if err := tx.QueryRow(ctx, `SELECT name FROM companies WHERE id::text = $1`, sc.Company).Scan(&company); errors.Is(err, pgx.ErrNoRows) {
				return nil
			} else if err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `DELETE FROM sso_link_consents k USING accounts a
		                            WHERE a.id = k.account_id AND NOT a.sso AND k.expires_at > $3 AND `+inScope+`
		                            RETURNING a.id::text, a.email`, sc.Domain, sc.Company, now)
		if err != nil {
			return err
		}
		type gone struct{ id, email string }
		gs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (gone, error) {
			var g gone
			return g, r.Scan(&g.id, &g.email)
		})
		if err != nil {
			return err
		}
		for _, g := range gs {
			if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+byID, "sso.link.withdraw",
				sc.audit(map[string]any{"account": g.id, "email": g.email}, company)); err != nil {
				return err
			}
		}
		n = len(gs)
		return nil
	})
	return n, err
}

// AtOnceCounts is, for the server's owner, each approved domain's and each company's AtOnce (those with neither
// left out), by the domain and by the company's id.
func AtOnceCounts(ctx context.Context, s *store.Store, byID string, now time.Time) (domains, companies map[string]AtOnce, err error) {
	domains, companies = map[string]AtOnce{}, map[string]AtOnce{}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwnerTx(ctx, tx, byID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `WITH cand AS (SELECT a.id, d.domain `+candidatesFrom+`),
			given AS (SELECT a.id, lower(substring(a.email from '@([^@]*)$')) AS domain FROM sso_link_consents k JOIN accounts a ON a.id = k.account_id
			          WHERE NOT a.sso AND k.expires_at > $3)
			SELECT 'd', domain, 1, 0 FROM cand
			UNION ALL SELECT 'c', m.company_id::text, 1, 0 FROM cand JOIN memberships m ON m.account_id = cand.id
			UNION ALL SELECT 'd', domain, 0, 1 FROM given WHERE domain IN (SELECT d.domain FROM sso_domains d WHERE d.approved_at IS NOT NULL)
			UNION ALL SELECT 'c', m.company_id::text, 0, 1 FROM given JOIN memberships m ON m.account_id = given.id`, "", "", now)
		if err != nil {
			return err
		}
		var kind, key string
		var l, a int
		_, err = pgx.ForEachRow(rows, []any{&kind, &key, &l, &a}, func() error {
			m := domains
			if kind == "c" {
				m = companies
			}
			c := m[key]
			c.Linkable += l
			c.Allowed += a
			m[key] = c
			return nil
		})
		return err
	})
	return domains, companies, err
}
