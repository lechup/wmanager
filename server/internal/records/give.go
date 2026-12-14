package records

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
)

// A computer given to an employee, and an account of theirs adopted, from the panel (v1.3, requirement 31b;
// docs/employees.md "Giving a computer, from the panel"): the records' part. The jobs and the state are drafted with
// it, in the same transaction.

// Give gives the employee a computer, in a transaction of the server's own (with the drafts of their account and the
// computer's groups), for one of the company's administrators: the employee locked, refused when they left (bad
// "employee"); with holder, the computer's record names them as its holder (a record made for it when it has none),
// as Save does it, in the audit log. Several employees' accounts may be on a computer; its record has one holder
// (decided 2026-12-14: the administrator chooses, each time).
func Give(ctx context.Context, tx pgx.Tx, accountID, companyID, employeeID, computerID string, holder bool, now time.Time) error {
	if !isUUID(employeeID) {
		return ErrNotFound
	}
	if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
		return err
	}
	var left *time.Time
	err := tx.QueryRow(ctx, `SELECT left_on FROM employees WHERE company_id = $1 AND id = $2 FOR SHARE`, companyID, employeeID).Scan(&left)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if left != nil {
		return bad("employee")
	}
	if !holder {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT `+recordColumns+recordsFrom+` WHERE r.company_id = $1 AND r.computer_id = $2 FOR UPDATE OF r`,
		companyID, computerID)
	if err != nil {
		return err
	}
	rec, err := pgx.CollectExactlyOneRow(rows, scanRecord)
	if errors.Is(err, pgx.ErrNoRows) {
		rec, err = Record{ComputerID: computerID}, nil
	}
	if err != nil {
		return err
	}
	if rec.EmployeeID == employeeID {
		return nil
	}
	rec.EmployeeID = employeeID
	saved, changed, err := saveRecord(ctx, tx, accountID, companyID, rec, nil, now)
	if err != nil || changed == nil {
		return unique(err) // a record made for it meanwhile: ErrComputerTaken
	}
	return entry(ctx, tx, accountID, companyID, "record.set", map[string]any{"record": saved.ID, "computer": saved.ComputerID, "changed": changed})
}

// Adoptable are the local accounts of the company's computers employee-adopt may take, by their inventories: local,
// not one Windows makes, without an employee's mark, not named admin (the state's administrator account, "" for
// none), on one of the computers (the newest state's); those named name first (case aside), then by computer and
// name, at most MaxAccountsShown. For one of its administrators. The job checks the rest itself (a description of
// wmanager's).
func Adoptable(ctx context.Context, s *store.Store, accountID, companyID, name, admin string, computers []string) ([]Account, error) {
	var out []Account
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT c.id, c.name, a.key, a.value->'enabled' = 'true'::jsonb, a.value->'password_required' = 'false'::jsonb, i.reported_at
			FROM inventories i JOIN computers c ON c.id = i.computer_id AND c.company_id = i.company_id,
			     jsonb_each(CASE WHEN jsonb_typeof(i.inventory->'local_accounts') = 'object' THEN i.inventory->'local_accounts'
			                     ELSE '{}'::jsonb END) a
			WHERE i.company_id = $1 AND jsonb_typeof(a.value) = 'object' AND coalesce(a.value->>'employee', '') = ''
			  AND coalesce(a.value->>'source', '') IN ('', 'Local') AND a.value->'builtin' IS DISTINCT FROM 'true'::jsonb
			  AND lower(a.key) <> lower($4) AND c.id = ANY($5)
			ORDER BY lower(a.key) = lower($2) DESC, c.name, c.id, a.key
			LIMIT $3`, companyID, name, MaxAccountsShown, admin, computers)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Account, error) {
			var a Account
			var enabled, none *bool
			err := r.Scan(&a.ComputerID, &a.ComputerName, &a.Name, &enabled, &none, &a.Since)
			a.Enabled, a.NoPassword = enabled != nil && *enabled, none != nil && *none
			return a, err
		})
		return err
	})
	return out, err
}

// AccountHolder is an account of an employee of the list's on a computer, by its inventory (v1.3, 31b-3).
type AccountHolder struct {
	Account
	EmployeeID, EmployeeName string
	Left                     bool
}

// AccountsOn are the accounts of the company's employees on a computer, by its inventory (local ones with an
// employee's mark of the list's), for one of its administrators: by name.
func AccountsOn(ctx context.Context, s *store.Store, accountID, companyID, computerID string) ([]AccountHolder, error) {
	var out []AccountHolder
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT c.id, c.name, a.key, a.value->'enabled' = 'true'::jsonb, e.id::text, e.name, e.left_on IS NOT NULL
			FROM inventories i JOIN computers c ON c.id = i.computer_id AND c.company_id = i.company_id,
			     jsonb_each(CASE WHEN jsonb_typeof(i.inventory->'local_accounts') = 'object' THEN i.inventory->'local_accounts'
			                     ELSE '{}'::jsonb END) a
			     JOIN employees e ON e.company_id = $1 AND replace(e.id::text, '-', '') = a.value->>'employee'
			WHERE i.company_id = $1 AND i.computer_id = $2 AND jsonb_typeof(a.value) = 'object'
			  AND coalesce(a.value->>'source', '') IN ('', 'Local')
			ORDER BY a.key
			LIMIT $3`, companyID, computerID, MaxAccountsShown)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (AccountHolder, error) {
			var a AccountHolder
			var enabled *bool
			err := r.Scan(&a.ComputerID, &a.ComputerName, &a.Name, &enabled, &a.EmployeeID, &a.EmployeeName, &a.Left)
			a.Enabled = enabled != nil && *enabled
			return a, err
		})
		return err
	})
	return out, err
}
