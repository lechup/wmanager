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

// opensSQL says whether a sign-in ($1 the account, $2 its connection or NULL, $3 its second factor) opens a company
// ($4); one not a member of it is the pages' to refuse (a company that doesn't require SSO isn't told apart).
const opensSQL = `SELECT NOT c.sso_required OR a.is_owner
	OR NOT EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.company_id = c.id)
	OR ($2::uuid IS NOT NULL AND EXISTS (SELECT 1 FROM sso_connections k WHERE k.id = $2::uuid
	        AND (k.company_id = c.id OR (k.company_id IS NULL AND k.mapping @> jsonb_build_array(jsonb_build_object('company', c.id::text))))))
	OR ($2::uuid IS NULL AND $3 = 'passkey' AND EXISTS (SELECT 1 FROM sso_breakglass b WHERE b.company_id = c.id AND b.account_id = a.id))
	FROM companies c, accounts a WHERE c.id::text = $4 AND a.id = $1`

// OpensTx says, in a transaction, whether a sign-in opens a company: true for one that doesn't require SSO, or no
// company.
func OpensTx(ctx context.Context, tx pgx.Tx, o Opener, companyID string) (bool, error) {
	var conn any
	if o.SSO != "" {
		conn = o.SSO
	}
	var ok bool
	err := tx.QueryRow(ctx, opensSQL, o.AccountID, conn, o.SecondFactor, companyID).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	return ok, err
}

// Opens says whether a session opens a company (OpensTx).
func (s *Service) Opens(ctx context.Context, ses Session, companyID string) (bool, error) {
	ok := false
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		ok, err = OpensTx(ctx, tx, Opener{AccountID: ses.AccountID, SSO: ses.SSO, SecondFactor: ses.SecondFactor}, companyID)
		return err
	})
	return ok, err
}

// SignOpens says whether a token of wmanager-sign opens a company: as the session its code came from.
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
		ok, err = OpensTx(ctx, tx, o, companyID)
		return err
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

// noteBreakglass writes, at a sign-in with a password and a passkey, a notice to the administrators of each company
// that requires SSO and names the account for a provider that is down, and an entry of its audit log
// (sso.breakglass.signin).
func (s *Service) noteBreakglass(ctx context.Context, tx pgx.Tx, a *accountRow) error {
	rows, err := tx.Query(ctx, `SELECT b.company_id FROM sso_breakglass b JOIN companies c ON c.id = b.company_id
	                            WHERE b.account_id = $1 AND c.sso_required ORDER BY 1`, a.id)
	if err != nil {
		return err
	}
	companies, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, c := range companies {
		if _, err := audit.Append(ctx, tx, audit.CompanyChain(c), c, "account:"+a.id, "sso.breakglass.signin",
			map[string]any{"email": a.email}); err != nil {
			return err
		}
		if err := notices.Add(ctx, tx, c, "breakglass", map[string]string{"email": a.email}, s.Now()); err != nil {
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
