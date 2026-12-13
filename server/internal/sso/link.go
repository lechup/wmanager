package sso

import (
	"context"
	"errors"
	"net/http"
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
	WHERE a.id::text = $1 AND NOT a.is_owner AND NOT a.sso AND NOT a.disabled
	  AND NOT EXISTS (SELECT 1 FROM sso_breakglass b WHERE b.account_id = a.id)`

// consentableSQL selects an account the owner may consent to link ($1 its id), locked: one to link, or one of SSO's
// (to be taken by another of the provider's accounts of its e-mail), and its connection.
const consentableSQL = `SELECT a.email, a.sso, a.sso_connection::text FROM accounts a
	WHERE a.id::text = $1 AND NOT a.is_owner AND NOT a.disabled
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
	return start(ctx, s, client, email, "", redirect, true, accountID, now)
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
