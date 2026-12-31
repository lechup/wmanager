package auth

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/notices"
	"github.com/lechup/wmanager/server/internal/store"
)

// A company that requires SSO (v1.3, requirement 20a; docs/v1.3.md "20 SSO for the panel") opens, to its members, only
// from a sign-in through a connection that covers it: its own, or the owner's whose rules name it. The server's owner
// always signs in with a password and the second factor, in case a provider fails; and at most two accounts of the
// company's still open it with a password and a passkey, for a provider that is down, each such sign-in e-mailed to
// all its administrators (and in its audit log, which its receivers get).

// Opener is a sign-in as a company sees it: its account, its connection ("" a password's) and its second factor.
type Opener struct {
	AccountID, SSO, SecondFactor string
}

// ErrClosed is a company closed (v1.3, requirement 26c), for one of its members: it opens to no one.
var ErrClosed = errors.New("auth: the company is closed")

// opensSQL says whether a sign-in ($1 the account, $2 its connection or NULL, $3 its second factor) opens a company
// ($4, its id as the panel writes it): freely (one that doesn't require SSO, the owner, a connection covering it; one
// neither a member of it nor an employee of it bound to the account, v1.5 part 44d, is the pages' to refuse, a company
// that doesn't require SSO not told apart), or as one of its accounts for a provider that is down; and whether it is
// closed, to one of its members or bound employees.
const opensSQL = `SELECT NOT c.sso_required OR a.is_owner
	OR NOT (EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.company_id = c.id)
	        OR EXISTS (SELECT 1 FROM employee_accounts e WHERE e.account_id = a.id AND e.company_id = c.id))
	OR ($2::uuid IS NOT NULL AND EXISTS (SELECT 1 FROM sso_connections k WHERE k.id = $2::uuid
	        AND (k.company_id = c.id OR (k.company_id IS NULL AND k.mapping @> jsonb_build_array(jsonb_build_object('company', c.id::text)))))),
	$2::uuid IS NULL AND $3 = 'passkey' AND EXISTS (SELECT 1 FROM sso_breakglass b WHERE b.company_id = c.id AND b.account_id = a.id),
	c.closed_at IS NOT NULL AND (EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.company_id = c.id)
	        OR EXISTS (SELECT 1 FROM employee_accounts e WHERE e.account_id = a.id AND e.company_id = c.id))
	FROM companies c, accounts a WHERE c.id::text = $4 AND a.id = $1`

// OpensTx says, in a transaction, whether a sign-in opens a company (true for one that doesn't require SSO, or no
// company: its pages answer for an id that isn't one, as they match it exactly), and whether only as one of its
// accounts for a provider that is down; ErrClosed for a company closed, to one of its members.
func OpensTx(ctx context.Context, tx pgx.Tx, o Opener, companyID string) (ok, breakglass bool, err error) {
	var conn any
	if o.SSO != "" {
		conn = o.SSO
	}
	var free, closed bool
	err = tx.QueryRow(ctx, opensSQL, o.AccountID, conn, o.SecondFactor, companyID).Scan(&free, &breakglass, &closed)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, false, nil
	}
	if err == nil && closed {
		return false, false, ErrClosed
	}
	if err != nil || free {
		return free, false, err
	}
	return breakglass, breakglass, nil
}

// Opens says whether a session opens a company (OpensTx); the first opening of a company in a session of one of its
// accounts for a provider that is down is noted (noteOpening).
func (s *Service) Opens(ctx context.Context, token string, ses Session, companyID string) (bool, error) {
	ok := false
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var bg bool
		var err error
		if ok, bg, err = OpensTx(ctx, tx, Opener{AccountID: ses.AccountID, SSO: ses.SSO, SecondFactor: ses.SecondFactor}, companyID); err != nil || !bg {
			return err
		}
		return s.noteOpening(ctx, tx, "sessions", token, ses.AccountID, companyID, "the panel")
	})
	return ok, err
}

// SignOpens says whether a token of wmanager-sign opens a company: as the session its code came from (each company it
// opens as an account for a provider that is down noted once).
func (s *Service) SignOpens(ctx context.Context, token, companyID string) (bool, error) {
	ok := false
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var o Opener
		var conn, factor *string
		err := tx.QueryRow(ctx, `SELECT account_id, sso_connection, second_factor FROM sign_tokens WHERE token_hash = $1`,
			tokenHash(token)).Scan(&o.AccountID, &conn, &factor)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSignToken
		} else if err != nil {
			return err
		}
		if conn != nil {
			o.SSO = *conn
		}
		if factor != nil {
			o.SecondFactor = *factor
		}
		var bg bool
		if ok, bg, err = OpensTx(ctx, tx, o, companyID); err != nil || !bg {
			return err
		}
		return s.noteOpening(ctx, tx, "sign_tokens", token, o.AccountID, companyID, "wmanager-sign")
	})
	return ok, err
}

// Breakglass says whether an account is one of a company's two that sign in with a password and a passkey.
func (s *Service) Breakglass(ctx context.Context, accountID, companyID string) (bool, error) {
	ok := false
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sso_breakglass WHERE account_id = $1 AND company_id::text = $2)`,
			accountID, companyID).Scan(&ok)
	})
	return ok, err
}

// noteOpening notes the first opening of a company that requires SSO by one of its accounts for a provider that is
// down, in a session or with a token of wmanager-sign (table): an entry of its audit log (sso.breakglass.open) and a
// notice to its administrators. A session's, not its sign-in's: one made before the account was named, or before the
// company required SSO, is noted as well.
func (s *Service) noteOpening(ctx context.Context, tx pgx.Tx, table, token, accountID, companyID, via string) error {
	tag, err := tx.Exec(ctx, `UPDATE `+table+` SET breakglass_noted = array_append(breakglass_noted, $2::uuid)
	                          WHERE token_hash = $1 AND NOT ($2::uuid = ANY (breakglass_noted))`, tokenHash(token), companyID)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	var email string
	if err := tx.QueryRow(ctx, `SELECT email FROM accounts WHERE id = $1`, accountID).Scan(&email); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "sso.breakglass.open",
		map[string]any{"email": email, "via": via}); err != nil {
		return err
	}
	return notices.Add(ctx, tx, companyID, "breakglass", map[string]string{"email": email}, s.Now())
}

// noteBreakglassPasskey notes a passkey added by an account for a provider that is down, in each company that names
// it (its audit log, sso.breakglass.passkey, and a notice to the administrators): one who has its password and its
// TOTP code would otherwise add a passkey of their own unseen, then open the company with it.
func (s *Service) noteBreakglassPasskey(ctx context.Context, tx pgx.Tx, accountID, email, name string) error {
	rows, err := tx.Query(ctx, `SELECT company_id::text FROM sso_breakglass WHERE account_id = $1 ORDER BY 1`, accountID)
	if err != nil {
		return err
	}
	companies, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, c := range companies {
		if _, err := audit.Append(ctx, tx, audit.CompanyChain(c), c, "account:"+accountID, "sso.breakglass.passkey",
			map[string]any{"email": email, "name": name}); err != nil {
			return err
		}
		if err := notices.Add(ctx, tx, c, "breakglass.passkey", map[string]string{"email": email, "name": name}, s.Now()); err != nil {
			return err
		}
	}
	return nil
}

// BreakglassIn are a company's accounts for a provider that is down (its member list says how each signs in).
func (s *Service) BreakglassIn(ctx context.Context, companyID string) ([]string, error) {
	var out []string
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT account_id::text FROM sso_breakglass WHERE company_id::text = $1 ORDER BY 1`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}
