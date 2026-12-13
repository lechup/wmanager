package auth

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// ErrNotYours: only the account itself, an administrator of a company it is a member of, or the server's owner ends
// its sessions.
var ErrNotYours = errors.New("auth: only the account, an administrator of its company, or the server's owner ends its sessions")

// EndSessions ends an account's sessions and its wmanager-sign codes and tokens at once (v1.3, requirement 20a; "End
// sessions"): by the account itself, by an administrator of a company it is a member of (companyID, "" none), or by
// the server's owner. In the server's audit log, and the company's when ended from it (account.sessions.end, e-mailed
// to the company's administrators). It returns how many sessions it ended.
func (s *Service) EndSessions(ctx context.Context, byID, accountID, companyID string) (int64, error) {
	var n int64
	err := s.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var email string
		var ok bool
		err := tx.QueryRow(ctx, `SELECT a.email, $1::text = $2::text
		                                OR EXISTS (SELECT 1 FROM accounts o WHERE o.id::text = $1 AND o.is_owner AND NOT o.disabled)
		                                OR ($3 <> '' AND EXISTS (SELECT 1 FROM memberships m JOIN accounts b ON b.id = m.account_id
		                                                         WHERE m.account_id::text = $1 AND m.company_id::text = $3 AND m.role = 'admin' AND NOT b.disabled)
		                                             AND EXISTS (SELECT 1 FROM memberships WHERE account_id = a.id AND company_id::text = $3))
		                         FROM accounts a WHERE a.id::text = $2`, byID, accountID, companyID).Scan(&email, &ok)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !ok) {
			return ErrNotYours
		} else if err != nil {
			return err
		}
		for _, table := range []string{"sign_codes", "sign_tokens"} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE account_id::text = $1`, accountID); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `DELETE FROM sessions WHERE account_id::text = $1`, accountID)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		d := map[string]any{"email": email, "sessions": n}
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+byID, "account.sessions.end", d); err != nil {
			return err
		}
		if companyID != "" {
			_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+byID, "account.sessions.end", d)
		}
		return err
	})
	return n, err
}
