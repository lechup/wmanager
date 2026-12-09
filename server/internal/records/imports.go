package records

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
)

// Importing records and employees from CSV (v1.3, requirement 35): the panel reads the file's columns (by their
// names in any of the panel's languages, or the keys below) into rows, and a whole file is taken or none of it. Rows
// match what there is: records by serial number, employees by e-mail or Windows account; the columns a file has are
// set (an empty cell empties the field), those it hasn't are left. A site named that the company hasn't is added.
// One audit entry per file, with the counts and the file's SHA-256.

// The columns of the records' and the employees' files, by their keys.
var (
	RecordColumns   = []string{"computer", "serial", "model", "employee", "account", "site", "asset_tag", "purchased", "supplier", "invoice", "warranty", "notes"}
	EmployeeColumns = []string{"name", "email", "account", "site", "joined", "left", "notes"}
)

// MaxImportRows is how many rows a file may have.
const MaxImportRows = 5000

// ErrImport is a file with rows that can't be taken (the RowErrors say which): nothing was.
var ErrImport = errors.New("records: rows of the file can't be taken")

// Row is a row of a file: its line, and the values of the columns it has, by key.
type Row struct {
	Line   int
	Values map[string]string
}

// RowError is why a row can't be taken: the field at fault (a key of records.field.<Field>, "" for the row) or the
// error.
type RowError struct {
	Line  int
	Field string
	Err   error
}

// Imported is what a file did: rows added, changed, the same as before, and sites added.
type Imported struct {
	Added, Changed, Same, Sites int
}

func (r Row) value(key string) (string, bool) {
	v, ok := r.Values[key]
	return strings.TrimSpace(v), ok
}

// siteByName is the company's site of that name, added when it has none ("" for an empty name).
func siteByName(ctx context.Context, tx pgx.Tx, companyID, name string, added *int) (string, error) {
	if name == "" {
		return "", nil
	}
	st := Site{Name: name}
	if err := st.Check(); err != nil {
		return "", err
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM sites WHERE company_id = $1 AND lower(name) = lower($2)`, companyID, st.Name).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		*added++
		err = tx.QueryRow(ctx, `INSERT INTO sites (company_id, name) VALUES ($1, $2) RETURNING id`, companyID, st.Name).Scan(&id)
	}
	return id, err
}

// rowError is a row's error from saving it: the field at fault where there is one.
func rowError(line int, err error) RowError {
	var be *BadError
	if errors.As(err, &be) {
		return RowError{Line: line, Field: be.Field}
	}
	return RowError{Line: line, Err: unique(err)}
}

// importFile runs a file's rows in one transaction of an administrator's, each through one, and writes the audit
// entry when all were taken; the rows' errors otherwise, with nothing taken.
func importFile(ctx context.Context, s *store.Store, accountID, companyID, action string, rows []Row, hash [32]byte,
	one func(tx pgx.Tx, r Row, done *Imported) error) (Imported, []RowError, error) {
	var done Imported
	var errs []RowError
	if len(rows) > MaxImportRows {
		return done, []RowError{{Line: rows[MaxImportRows].Line, Err: errors.New("records: at most 5000 rows")}}, ErrImport
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		done, errs = Imported{}, nil
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		for _, r := range rows {
			// Each row in a savepoint: a refusal of the database (a unique index) leaves the others to check
			if _, err := tx.Exec(ctx, `SAVEPOINT row`); err != nil {
				return err
			}
			if err := one(tx, r, &done); err != nil {
				errs = append(errs, rowError(r.Line, err))
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT row`); err != nil {
					return err
				}
				if len(errs) >= 50 {
					break
				}
			}
		}
		if len(errs) > 0 {
			return ErrImport
		}
		return entry(ctx, tx, accountID, companyID, action, map[string]any{"added": done.Added, "changed": done.Changed,
			"same": done.Same, "sites_added": done.Sites, "sha256": hex.EncodeToString(hash[:])})
	})
	return done, errs, err
}

// ImportRecords takes a file of records (RecordColumns; "computer" and "employee" are only shown, the employee is
// matched by "account"), as one of the company's administrators asks. A row is matched by its serial number: the
// record known by it, else a new one, of the enrolled computer whose inventory gives that serial when one does.
func ImportRecords(ctx context.Context, s *store.Store, accountID, companyID string, rows []Row, hash [32]byte, now time.Time) (Imported, []RowError, error) {
	return importFile(ctx, s, accountID, companyID, "records.import", rows, hash, func(tx pgx.Tx, r Row, done *Imported) error {
		serial, _ := r.value("serial")
		if serial = Serial(serial); serial == "" {
			return bad("serial")
		}
		var rec Record
		var ids []string
		rs, err := tx.Query(ctx, `SELECT id::text FROM records WHERE company_id = $1 AND lower(serial) = lower($2) LIMIT 2`, companyID, serial)
		if err != nil {
			return err
		}
		if ids, err = pgx.CollectRows(rs, pgx.RowTo[string]); err != nil {
			return err
		}
		switch len(ids) {
		case 0: // a new record: of the computer the inventory says has that serial, when one without a record does
			rec.Serial = serial
			err := tx.QueryRow(ctx, `SELECT c.id FROM computers c JOIN inventories i ON i.computer_id = c.id
			                         WHERE c.company_id = $1 AND lower(i.inventory->'system'->>'serial') = lower($2)
			                           AND NOT EXISTS (SELECT 1 FROM records r WHERE r.computer_id = c.id) LIMIT 1`,
				companyID, serial).Scan(&rec.ComputerID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		case 1:
			rows, err := tx.Query(ctx, `SELECT `+recordColumns+recordsFrom+` WHERE r.company_id = $1 AND r.id = $2`, companyID, ids[0])
			if err != nil {
				return err
			}
			if rec, err = pgx.CollectExactlyOneRow(rows, scanRecord); err != nil {
				return err
			}
		default:
			return bad("serial") // two records of one serial: the file can't tell which
		}
		if v, ok := r.value("model"); ok && rec.ComputerID == "" {
			rec.Model = v
		}
		for key, to := range map[string]*string{"asset_tag": &rec.AssetTag, "supplier": &rec.Supplier, "invoice": &rec.Invoice, "notes": &rec.Notes} {
			if v, ok := r.value(key); ok {
				*to = v
			}
		}
		for key, to := range map[string]**time.Time{"purchased": &rec.Purchased, "warranty": &rec.WarrantyUntil} {
			if v, ok := r.value(key); ok {
				d, err := Date(v)
				if err != nil {
					return bad(key)
				}
				*to = d
			}
		}
		if v, ok := r.value("site"); ok {
			if rec.SiteID, err = siteByName(ctx, tx, companyID, v, &done.Sites); err != nil {
				return bad("site")
			}
		}
		if v, ok := r.value("account"); ok {
			rec.EmployeeID = ""
			if v != "" {
				err := tx.QueryRow(ctx, `SELECT id FROM employees WHERE company_id = $1 AND lower(account) = lower($2) AND left_on IS NULL`,
					companyID, v).Scan(&rec.EmployeeID)
				if errors.Is(err, pgx.ErrNoRows) {
					return bad("employee")
				} else if err != nil {
					return err
				}
			}
		}
		_, changed, err := saveRecord(ctx, tx, accountID, companyID, rec, now)
		switch {
		case err != nil:
			return err
		case rec.ID == "":
			done.Added++
		case changed == nil:
			done.Same++
		default:
			done.Changed++
		}
		return nil
	})
}

// ImportEmployees takes a file of employees (EmployeeColumns), as one of the company's administrators asks;
// adminAccounts as for SaveEmployee. A row is matched by its e-mail address, else its Windows account; else it is a
// new employee.
func ImportEmployees(ctx context.Context, s *store.Store, accountID, companyID string, rows []Row, adminAccounts []string, hash [32]byte, now time.Time) (Imported, []RowError, error) {
	return importFile(ctx, s, accountID, companyID, "employees.import", rows, hash, func(tx pgx.Tx, r Row, done *Imported) error {
		email, _ := r.value("email")
		account, _ := r.value("account")
		var e Employee
		var id string
		if email != "" || account != "" {
			err := tx.QueryRow(ctx, `SELECT id::text FROM employees WHERE company_id = $1
			                         AND (($2 <> '' AND lower(email) = lower($2)) OR ($2 = '' AND $3 <> '' AND lower(account) = lower($3)))
			                         ORDER BY left_on IS NOT NULL, created_at DESC LIMIT 1`, companyID, email, account).Scan(&id)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if id != "" {
			rows, err := tx.Query(ctx, `SELECT `+employeeColumns+` FROM employees WHERE company_id = $1 AND id = $2`, companyID, id)
			if err != nil {
				return err
			}
			if e, err = pgx.CollectExactlyOneRow(rows, scanEmployee); err != nil {
				return err
			}
		}
		for key, to := range map[string]*string{"name": &e.Name, "email": &e.Email, "account": &e.Account, "notes": &e.Notes} {
			if v, ok := r.value(key); ok {
				*to = v
			}
		}
		for key, to := range map[string]**time.Time{"joined": &e.Joined, "left": &e.Left} {
			if v, ok := r.value(key); ok {
				d, err := Date(v)
				if err != nil {
					return bad(key)
				}
				*to = d
			}
		}
		if v, ok := r.value("site"); ok {
			var err error
			if e.SiteID, err = siteByName(ctx, tx, companyID, v, &done.Sites); err != nil {
				return bad("site")
			}
		}
		_, changed, err := saveEmployee(ctx, tx, accountID, companyID, e, adminAccounts, now)
		switch {
		case err != nil:
			return err
		case e.ID == "":
			done.Added++
		case changed == nil:
			done.Same++
		default:
			done.Changed++
		}
		return nil
	})
}

// Offers are the records a computer enrolled again may take (v1.3: a computer reset and installed again gets a new
// id): of each enrolled computer without a record, the record without a computer known by the serial number its
// inventory gives. The company's administrators'.
func Offers(ctx context.Context, s *store.Store, accountID, companyID string) (map[string]Record, error) {
	out := map[string]Record{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT pc.id, `+recordColumns+recordsFrom+`
			JOIN computers pc ON pc.company_id = r.company_id
			JOIN inventories pi ON pi.computer_id = pc.id
			WHERE r.company_id = $1 AND r.computer_id IS NULL AND r.serial <> ''
			  AND lower(pi.inventory->'system'->>'serial') = lower(r.serial)
			  AND NOT EXISTS (SELECT 1 FROM records x WHERE x.computer_id = pc.id)`, companyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pc string
			var rec Record
			if err := rows.Scan(append([]any{&pc}, recordDest(&rec)...)...); err != nil {
				return err
			}
			out[pc] = rec
		}
		return rows.Err()
	})
	return out, err
}
