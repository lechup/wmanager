package records

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
)

// An employee leaving from the panel (v1.3, requirement 31b; docs/employees.md "Leaving, from the panel"): the
// company's share for the leavers' profiles, where employee-leave copies a leaver's profile, set by its
// administrators and put in each leave's job as its value "share" (the panel checks it as the job would be; the job,
// wmanager-sign and the computers check it again); and an employee marked as left with their leave's jobs drafted.

// MaxLeaversShare is the longest share kept (the item's rule allows less).
const MaxLeaversShare = 600

// LeaveItem is the library's item of a leave.
const LeaveItem = "employee-leave"

// LeaveKeyPrefix begins the keys of an employee's leave's drafts (their id, 32 hex digits): the computer and the
// account follow.
func LeaveKeyPrefix(employee string) string { return LeaveItem + ":" + employee + ":" }

// dropJoins deletes the employee's waiting drafts of employee-join and employee-adopt (their keys), as they leave or
// are removed: signed after, they would make or mark an account of theirs again (the server refuses them then too).
// A state drafted with a join stays: the computer's groups. Such jobs signed already whose runs no computer took yet
// end refused, never handed out (one a computer fetched already may still run: the leave's job then disables it, as
// its run is the newer).
func dropJoins(ctx context.Context, tx pgx.Tx, companyID, id string, now time.Time) error {
	emp := strings.ReplaceAll(id, "-", "")
	if _, err := tx.Exec(ctx, `DELETE FROM drafts WHERE company_id = $1 AND (starts_with(once_key, $2) OR starts_with(once_key, $3))`,
		companyID, "employee-join:"+emp+":", "employee-adopt:"+emp+":"); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE job_runs SET status = 'refused', reason = 'the employee left', ended_at = $3
	                        WHERE company_id = $1 AND employee = $2 AND item IN ('employee-join', 'employee-adopt') AND status = 'waiting'`,
		companyID, emp, now)
	return err
}

// leaveStarted is an employee's leave whose jobs are drafted or ran (their run kept, or their draft waiting).
func leaveStarted(ctx context.Context, tx pgx.Tx, companyID, id string) (bool, error) {
	emp := strings.ReplaceAll(id, "-", "")
	var started bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM job_runs WHERE company_id = $1 AND employee = $2 AND item = $3)
	                         OR EXISTS (SELECT 1 FROM drafts WHERE company_id = $1 AND starts_with(once_key, $4))`,
		companyID, emp, LeaveItem, LeaveKeyPrefix(emp)).Scan(&started)
	return started, err
}

// ErrLeftOther is a leave whose employee is marked as left on another date meanwhile (the copies' folders are named
// by it).
var ErrLeftOther = errors.New("records: the employee is marked as left on another date")

// LeaversShare is the company's share for the leavers' profiles ("" for none), for one of its administrators.
func LeaversShare(ctx context.Context, s *store.Store, accountID, companyID string) (string, error) {
	var share string
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT share FROM company_leavers WHERE company_id = $1`, companyID).Scan(&share)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return share, err
}

// SetLeaversShare sets the company's share for the leavers' profiles ("" for none), checked by the caller, for one of
// its administrators; a change goes in the company's audit log.
func SetLeaversShare(ctx context.Context, s *store.Store, accountID, companyID, share string, now time.Time) error {
	if len(share) > MaxLeaversShare {
		return &BadError{Field: "leaversshare"}
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error { // as the records' changes: the audit log's head
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		// The company's row locked first: the share's may not be there yet
		if _, err := tx.Exec(ctx, `SELECT 1 FROM companies WHERE id = $1 FOR NO KEY UPDATE`, companyID); err != nil {
			return err
		}
		var before string
		err := tx.QueryRow(ctx, `SELECT share FROM company_leavers WHERE company_id = $1`, companyID).Scan(&before)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if before == share {
			return nil
		}
		if share == "" {
			_, err = tx.Exec(ctx, `DELETE FROM company_leavers WHERE company_id = $1`, companyID)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO company_leavers (company_id, share, set_at, set_by) VALUES ($1, $2, $3, $4)
			                       ON CONFLICT (company_id) DO UPDATE SET share = $2, set_at = $3, set_by = $4`, companyID, share, now, accountID)
		}
		if err != nil {
			return err
		}
		return entry(ctx, tx, accountID, companyID, "company.leavers_share", map[string]any{"from": before, "to": share})
	})
}

// MarkLeft marks the employee as left on the date (UTC midnight), in a transaction of the server's own (with their
// leave's drafts), for one of the company's administrators: only that field, under the employee's lock, so a second
// leave waits for the first. Marked on that date already, nothing changes; on another, ErrLeftOther. The date is
// from their joining to now (one who leaves later is marked on the day). What they held goes back.
func MarkLeft(ctx context.Context, tx pgx.Tx, accountID, companyID, id string, date, now time.Time) error {
	if !isUUID(id) {
		return ErrNotFound
	}
	if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
		return err
	}
	var joined, left *time.Time
	err := tx.QueryRow(ctx, `SELECT joined_on, left_on FROM employees WHERE company_id = $1 AND id = $2 FOR UPDATE`,
		companyID, id).Scan(&joined, &left)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if left != nil {
		if sameDate(left, &date) {
			return nil
		}
		return ErrLeftOther
	}
	if date.After(now) || (joined != nil && date.Before(*joined)) {
		return bad("left")
	}
	if _, err := tx.Exec(ctx, `UPDATE employees SET left_on = $3 WHERE company_id = $1 AND id = $2`, companyID, id, date); err != nil {
		return err
	}
	if err := dropJoins(ctx, tx, companyID, id, now); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE records SET employee_id = NULL, set_at = $3, set_by = nullif($4, '')::uuid
	                           WHERE company_id = $1 AND employee_id = $2`, companyID, id, now, accountID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE record_holders SET until = greatest($3, since) WHERE company_id = $1 AND employee_id = $2 AND until IS NULL`,
		companyID, id, now); err != nil {
		return err
	}
	return entry(ctx, tx, accountID, companyID, "employee.set", map[string]any{"employee": id, "changed": []string{"left"}})
}
