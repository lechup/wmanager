package records

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
)

// The company's share for the leavers' profiles (v1.3, requirement 31b): where employee-leave copies a leaver's
// profile, set by its administrators in the panel and put in each leave's job as its value "share". The panel checks
// it by the library item's rule; the job, wmanager-sign and the computers check it again.

// MaxLeaversShare is the longest share kept (the item's rule allows less).
const MaxLeaversShare = 600

// LeaversShare is the company's share for the leavers' profiles ("" for none), for one of its administrators.
func LeaversShare(ctx context.Context, s *store.Store, accountID, companyID string) (string, error) {
	var share string
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT leavers_share FROM companies WHERE id = $1`, companyID).Scan(&share)
	})
	return share, err
}

// SetLeaversShare sets the company's share for the leavers' profiles ("" for none), checked by the caller, for one of
// its administrators; a change goes in the company's audit log.
func SetLeaversShare(ctx context.Context, s *store.Store, accountID, companyID, share string) error {
	if len(share) > MaxLeaversShare {
		return &BadError{Field: "leaversshare"}
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error { // as the records' changes: the audit log's head
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var before string
		if err := tx.QueryRow(ctx, `SELECT leavers_share FROM companies WHERE id = $1 FOR UPDATE`, companyID).Scan(&before); err != nil {
			return err
		}
		if before == share {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE companies SET leavers_share = $2 WHERE id = $1`, companyID, share); err != nil {
			return err
		}
		return entry(ctx, tx, accountID, companyID, "company.leavers_share", map[string]any{"from": before, "to": share})
	})
}
