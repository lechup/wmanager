package records

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/store"
)

// Importing records and employees from CSV (v1.3, requirement 35): the panel reads the file's columns (by their
// names in any of the panel's languages, or the keys below) into rows, and a whole file is taken or none of it. Rows
// match what there is: records by serial number (else by their computer's name), employees by e-mail address, else
// Windows account, else name, among those who left or haven't as the row says; a match that isn't one entry, or an
// entry two rows match, is refused. The columns a file has are set (an empty cell empties the field), those it hasn't
// are left. A site named that the company hasn't is added. One audit entry per file, with the counts and the file's
// SHA-256. A file downloaded is taken back as it is.

// The columns of the records' and the employees' files, by their keys.
var (
	RecordColumns   = []string{"computer", "serial", "model", "employee", "account", "site", "asset_tag", "purchased", "supplier", "invoice", "warranty", "notes"}
	EmployeeColumns = []string{"name", "email", "account", "site", "joined", "left", "notes"}
)

// MaxImportRows is how many rows a file may have.
const MaxImportRows = 5000

// Errors of a file.
var (
	// ErrImport is a file with rows that can't be taken (the RowErrors say which): nothing was.
	ErrImport = errors.New("records: rows of the file can't be taken")
	// ErrTooManyRows is a file of more than MaxImportRows rows.
	ErrTooManyRows = errors.New("records: at most 5000 rows")
)

// Row is a row of a file: its line, and the values of the columns it has, by key.
type Row struct {
	Line   int
	Values map[string]string
}

// RowError is why a row can't be taken: the field at fault (a key of records.field.<Field>; "match" for a row that
// doesn't tell which entry it is) or the error.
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

// sqlSerial is a serial number in SQL as Serial and clip keep it, for comparing: trimmed, its spaces one, lower case.
func sqlSerial(expr string) string {
	return `lower(regexp_replace(btrim(` + expr + `), '\s+', ' ', 'g'))`
}

// siteByName is the company's site of that name, added when it has none ("" for an empty name).
func siteByName(ctx context.Context, tx pgx.Tx, companyID, name string, added *int) (string, error) {
	if name == "" {
		return "", nil
	}
	st := Site{Name: name}
	if err := st.Check(); err != nil {
		return "", bad("site")
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM sites WHERE company_id = $1 AND lower(name) = lower($2)`, companyID, st.Name).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		*added++
		err = tx.QueryRow(ctx, `INSERT INTO sites (company_id, name) VALUES ($1, $2) RETURNING id`, companyID, st.Name).Scan(&id)
	}
	return id, err
}

// rowLevel says whether a row's error is the row's (said with it) rather than the server's (which ends the import).
func rowLevel(err error) bool {
	var be *BadError
	return errors.As(err, &be) || errors.Is(err, ErrAccountTaken) || errors.Is(err, ErrAccountMade) || errors.Is(err, ErrNameTaken) ||
		errors.Is(err, ErrComputerTaken) || errors.Is(err, ErrNotFound)
}

// importFile runs a file's rows in one transaction of an administrator's, each through one, and writes the audit
// entry when all were taken; the rows' errors otherwise, with nothing taken. A row the database refuses (another
// transaction took an account meanwhile) ends the file there, as the transaction can't go on.
func importFile(ctx context.Context, s *store.Store, accountID, companyID, action string, rows []Row, hash [32]byte,
	one func(tx pgx.Tx, r Row, done *Imported, seen map[string]int) error) (Imported, []RowError, error) {
	var done Imported
	var errs []RowError
	if len(rows) > MaxImportRows {
		return done, []RowError{{Line: rows[MaxImportRows].Line, Err: ErrTooManyRows}}, ErrImport
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		done, errs = Imported{}, nil
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		seen := map[string]int{} // the entries matched, by id: each by one row
		for _, r := range rows {
			err := one(tx, r, &done, seen)
			var pe *pgconn.PgError
			switch {
			case err == nil:
				continue
			case errors.As(err, &pe) && pe.Code == "23505":
				errs = append(errs, RowError{Line: r.Line, Err: unique(err)})
			case !rowLevel(err):
				return err
			default:
				var be *BadError
				if errors.As(err, &be) {
					errs = append(errs, RowError{Line: r.Line, Field: be.Field})
				} else {
					errs = append(errs, RowError{Line: r.Line, Err: err})
				}
				if len(errs) < 50 {
					continue
				}
			}
			break
		}
		if len(errs) > 0 {
			return ErrImport
		}
		return entry(ctx, tx, accountID, companyID, action, map[string]any{"added": done.Added, "changed": done.Changed,
			"same": done.Same, "sites_added": done.Sites, "sha256": hex.EncodeToString(hash[:])})
	})
	return done, errs, err
}

// once notes the entry a row matched: refused when another row of the file did.
func once(seen map[string]int, id string, line int) error {
	if id == "" {
		return nil
	}
	if _, ok := seen[id]; ok {
		return bad("match")
	}
	seen[id] = line
	return nil
}

// ids are the first ids a query gives (at most 2: one, or not one).
func ids(ctx context.Context, tx pgx.Tx, sql string, args ...any) ([]string, error) {
	rows, err := tx.Query(ctx, sql+` LIMIT 2`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ImportRecords takes a file of records (RecordColumns), as one of the company's administrators asks. A row is matched
// by its serial number (two records of it: by the computer's name too), else by its computer's name; else it is a new
// record, of the enrolled computer whose inventory gives that serial when it has none. Its employee is the one of its
// Windows account, else of its name, among those who haven't left; "model" counts for equipment not enrolled only.
func ImportRecords(ctx context.Context, s *store.Store, accountID, companyID string, rows []Row, hash [32]byte, now time.Time) (Imported, []RowError, error) {
	return importFile(ctx, s, accountID, companyID, "records.import", rows, hash, func(tx pgx.Tx, r Row, done *Imported, seen map[string]int) error {
		serial, _ := r.value("serial")
		serial = Serial(serial)
		computer, _ := r.value("computer")
		var found []string
		var err error
		switch {
		case serial != "":
			if found, err = ids(ctx, tx, `SELECT r.id::text FROM records r WHERE r.company_id = $1 AND `+sqlSerial("r.serial")+` = `+sqlSerial("$2"),
				companyID, serial); err != nil {
				return err
			}
			switch {
			case len(found) == 2 && computer != "": // two records of one serial: the one of the computer named
				if found, err = ids(ctx, tx, `SELECT r.id::text FROM records r JOIN computers c ON c.id = r.computer_id
				                              WHERE r.company_id = $1 AND `+sqlSerial("r.serial")+` = `+sqlSerial("$2")+` AND c.name = $3`,
					companyID, serial, computer); err != nil {
					return err
				}
				if len(found) == 0 {
					return bad("match")
				}
			case len(found) == 2: // the one without a computer (a computer enrolled again has its own, empty, since v1.4)
				if found, err = ids(ctx, tx, `SELECT r.id::text FROM records r WHERE r.company_id = $1 AND r.computer_id IS NULL
				                              AND `+sqlSerial("r.serial")+` = `+sqlSerial("$2"), companyID, serial); err != nil {
					return err
				}
				if len(found) == 0 {
					return bad("match")
				}
			}
		case computer != "": // a computer whose inventory gives no serial number: by its name
			if found, err = ids(ctx, tx, `SELECT r.id::text FROM records r JOIN computers c ON c.id = r.computer_id
			                              WHERE r.company_id = $1 AND c.name = $2`, companyID, computer); err != nil {
				return err
			}
		default:
			return bad("serial")
		}
		var rec Record
		switch len(found) {
		case 0: // a new record: of the computer the inventory says has that serial (or of that name), when it has none
			rec.Serial = serial
			q := `SELECT c.id::text FROM computers c LEFT JOIN inventories i ON i.computer_id = c.id
			      WHERE c.company_id = $1 AND NOT EXISTS (SELECT 1 FROM records r WHERE r.computer_id = c.id) AND `
			var pcs []string
			if serial != "" {
				pcs, err = ids(ctx, tx, q+sqlSerial("i.inventory->'system'->>'serial'")+` = `+sqlSerial("$2"), companyID, serial)
			} else {
				pcs, err = ids(ctx, tx, q+`c.name = $2`, companyID, computer)
			}
			switch {
			case err != nil:
				return err
			case len(pcs) == 1:
				rec.ComputerID = pcs[0]
			case len(pcs) > 1 || serial == "":
				return bad("match")
			}
		case 1:
			rs, err := tx.Query(ctx, `SELECT `+recordColumns+recordsFrom+` WHERE r.company_id = $1 AND r.id = $2 FOR UPDATE OF r`, companyID, found[0])
			if err != nil {
				return err
			}
			if rec, err = pgx.CollectExactlyOneRow(rs, scanRecord); err != nil {
				return err
			}
			if err := once(seen, rec.ID, r.Line); err != nil {
				return err
			}
		default:
			// Two records of one serial, and nothing telling which (an old computer not removed yet, enrolled again
			// with the same name): a row that changes neither is the same, as a file downloaded is taken back
			for _, id := range found {
				rs, err := tx.Query(ctx, `SELECT `+recordColumns+recordsFrom+` WHERE r.company_id = $1 AND r.id = $2 FOR UPDATE OF r`, companyID, id)
				if err != nil {
					return err
				}
				old, err := pgx.CollectExactlyOneRow(rs, scanRecord)
				if err != nil {
					return err
				}
				rec := old
				if err := applyRecordRow(ctx, tx, companyID, r, &rec, done); err != nil {
					return err
				}
				if len(recordChanges(old, rec)) == 0 {
					if err := once(seen, old.ID, r.Line); err != nil {
						return err
					}
					done.Same++
					return nil
				}
			}
			return bad("match")
		}
		if err := applyRecordRow(ctx, tx, companyID, r, &rec, done); err != nil {
			return err
		}
		saved, changed, err := saveRecord(ctx, tx, accountID, companyID, rec, nil, now)
		switch {
		case err != nil:
			return err
		case rec.ID == "":
			// A new record: a later row of the file matching it is the file's mistake, as for one there before
			if err := once(seen, saved.ID, r.Line); err != nil {
				return err
			}
			done.Added++
		case changed == nil:
			done.Same++
		default:
			done.Changed++
		}
		return nil
	})
}

// applyRecordRow gives a record the values a row of a file has (a column it hasn't leaves the record's).
func applyRecordRow(ctx context.Context, tx pgx.Tx, companyID string, r Row, rec *Record, done *Imported) error {
	var err error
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
			return err
		}
	}
	account, hasAccount := r.value("account")
	name, hasName := r.value("employee")
	if hasAccount || hasName { // by the Windows account; by the name when the row gives no account
		rec.EmployeeID = ""
		var who []string
		switch {
		case account != "":
			who, err = ids(ctx, tx, `SELECT id::text FROM employees WHERE company_id = $1 AND lower(account) = lower($2) AND left_on IS NULL`,
				companyID, account)
		case name != "":
			who, err = ids(ctx, tx, `SELECT id::text FROM employees WHERE company_id = $1 AND lower(name) = lower($2) AND left_on IS NULL`,
				companyID, name)
		}
		switch {
		case err != nil:
			return err
		case len(who) == 1:
			rec.EmployeeID = who[0]
		case account != "" || name != "":
			return bad("employee")
		}
	}
	return nil
}

// ImportEmployees takes a file of employees (EmployeeColumns), as one of the company's administrators asks;
// adminAccounts as for SaveEmployee. A row is matched by its e-mail address (with its Windows account too when two
// entries have that address), else by its Windows account, else by its name (of an entry with neither); among those
// who left on the row's date when it gives one, else those who haven't left (a file without the column: any). None:
// a new employee.
func ImportEmployees(ctx context.Context, s *store.Store, accountID, companyID string, rows []Row, adminAccounts []string, hash [32]byte, now time.Time) (Imported, []RowError, error) {
	return importFile(ctx, s, accountID, companyID, "employees.import", rows, hash, func(tx pgx.Tx, r Row, done *Imported, seen map[string]int) error {
		email, _ := r.value("email")
		account, _ := r.value("account")
		name, _ := r.value("name")
		left, hasLeft := r.value("left")
		var leftOn *time.Time
		if hasLeft {
			var err error
			if leftOn, err = Date(left); err != nil {
				return bad("left")
			}
		}
		// Among those who left on the row's date (none: who haven't left); a file without the column, those who haven't
		// left first, then any
		statuses := []bool{false}
		if !hasLeft {
			statuses = []bool{false, true}
		}
		var found []string
		var err error
	match:
		for _, anyLeaving := range statuses {
			for _, by := range []struct{ value, where string }{
				{email, `lower(email) = lower($4) AND ($5 = '' OR lower(account) = lower($5))`},
				{email, `lower(email) = lower($4)`},
				{account, `lower(account) = lower($4)`},
				{name, `lower(name) = lower($4) AND email = '' AND account = ''`},
			} {
				if by.value == "" {
					continue
				}
				if found, err = ids(ctx, tx, `SELECT id::text FROM employees WHERE company_id = $1 AND `+by.where+`
				                              AND ($2::boolean OR left_on IS NOT DISTINCT FROM $3::date) AND $5::text IS NOT NULL`,
					companyID, anyLeaving, leftOn, by.value, account); err != nil {
					return err
				}
				if len(found) > 0 {
					break match
				}
			}
		}
		if len(found) > 1 {
			return bad("match")
		}
		var e Employee
		if len(found) == 1 {
			rs, err := tx.Query(ctx, `SELECT `+employeeColumns+` FROM employees WHERE company_id = $1 AND id = $2 FOR UPDATE`, companyID, found[0])
			if err != nil {
				return err
			}
			if e, err = pgx.CollectExactlyOneRow(rs, scanEmployee); err != nil {
				return err
			}
			if err := once(seen, e.ID, r.Line); err != nil {
				return err
			}
		}
		for key, to := range map[string]*string{"name": &e.Name, "email": &e.Email, "account": &e.Account, "notes": &e.Notes} {
			if v, ok := r.value(key); ok {
				*to = v
			}
		}
		if hasLeft {
			e.Left = leftOn
		}
		if v, ok := r.value("joined"); ok {
			d, err := Date(v)
			if err != nil {
				return bad("joined")
			}
			e.Joined = d
		}
		if v, ok := r.value("site"); ok {
			if e.SiteID, err = siteByName(ctx, tx, companyID, v, &done.Sites); err != nil {
				return err
			}
		}
		saved, changed, err := saveEmployee(ctx, tx, accountID, companyID, e, adminAccounts, false, now)
		switch {
		case err != nil:
			return err
		case e.ID == "":
			// A new employee: a later row of the file matching them is the file's mistake, as for one there before
			if err := once(seen, saved.ID, r.Line); err != nil {
				return err
			}
			done.Added++
		case changed == nil:
			done.Same++
		default:
			done.Changed++
		}
		return nil
	})
}

// unsetRecord is SQL saying that the record x holds nothing an administrator gave it, nor had a holder: as its
// computer's enrollment made it (v1.4, part 33c-1), its serial number and model the inventory's. An enrolled
// computer's such record is given up for the one it is offered, its BIOS passwords moving to it (part 33c-2).
const unsetRecord = `x.employee_id IS NULL AND x.site_id IS NULL AND x.asset_tag = '' AND x.purchased_on IS NULL
	AND x.supplier = '' AND x.invoice = '' AND x.warranty_until IS NULL AND x.notes = ''
	AND NOT EXISTS (SELECT 1 FROM record_holders h WHERE h.record_id = x.id)`

// emptyRecord is unsetRecord holding no BIOS password either (part 33c-2): removed with its computer.
const emptyRecord = unsetRecord + `
	AND NOT EXISTS (SELECT 1 FROM bios_passwords b WHERE b.record_id = x.id AND (b.current_id <> '' OR b.pending_id <> ''))`

// Offers are the records a computer enrolled again may take (v1.3: a computer reset and installed again gets a new
// id): of each enrolled computer without a record, or whose record is empty (as its enrollment made it since v1.4),
// the one record without a computer known by the serial number its inventory gives (two such records: none, an
// administrator chooses; a record two such computers give the serial of: to none, as one may give another's). The
// company's administrators'.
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
			  AND `+sqlSerial("pi.inventory->'system'->>'serial'")+` = `+sqlSerial("r.serial")+`
			  AND NOT EXISTS (SELECT 1 FROM records x WHERE x.computer_id = pc.id AND NOT (`+unsetRecord+`))
			ORDER BY pc.id, r.id`, companyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		two := map[string]bool{}
		by := map[string][]string{} // a record's computers
		for rows.Next() {
			var pc string
			var rec Record
			if err := rows.Scan(append([]any{&pc}, recordDest(&rec)...)...); err != nil {
				return err
			}
			if _, ok := out[pc]; ok {
				two[pc] = true
			}
			out[pc] = rec
			by[rec.ID] = append(by[rec.ID], pc)
		}
		for _, pcs := range by {
			if len(pcs) > 1 {
				for _, pc := range pcs {
					two[pc] = true
				}
			}
		}
		for pc := range two {
			delete(out, pc)
		}
		return rows.Err()
	})
	return out, err
}

// Take gives an enrolled computer the record it is offered (Offers), as one of the company's administrators asks:
// checked again in the transaction that takes it, with the record as it is then. The computer's own record, as its
// enrollment made it, goes, its BIOS passwords moving to the record taken, the newer staying (one that isn't:
// ErrComputerTaken).
func Take(ctx context.Context, s *store.Store, accountID, companyID, recordID, computerID string, now time.Time) error {
	if !isUUID(recordID) {
		return ErrNotFound
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rs, err := tx.Query(ctx, `SELECT `+recordColumns+recordsFrom+`
		                          WHERE r.company_id = $1 AND r.id = $2 AND r.computer_id IS NULL AND r.serial <> ''
		                            AND EXISTS (SELECT 1 FROM computers pc JOIN inventories pi ON pi.computer_id = pc.id
		                                        WHERE pc.company_id = $1 AND pc.id = $3
		                                          AND `+sqlSerial("pi.inventory->'system'->>'serial'")+` = `+sqlSerial("r.serial")+`)
		                          FOR UPDATE OF r`, companyID, recordID, computerID)
		if err != nil {
			return err
		}
		rec, err := pgx.CollectExactlyOneRow(rs, scanRecord)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		// The computer's own, locked first: a BIOS password its agent sends meanwhile is moved, not lost
		var gone string
		if err := tx.QueryRow(ctx, `SELECT id FROM records WHERE company_id = $1 AND computer_id = $2 FOR UPDATE`,
			companyID, computerID).Scan(&gone); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var moved map[string]any
		if gone != "" {
			var unset bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM records x WHERE x.id = $1 AND `+unsetRecord+`)`, gone).Scan(&unset); err != nil {
				return err
			}
			if !unset {
				return ErrComputerTaken
			}
			if moved, err = moveBIOSPasswords(ctx, tx, companyID, gone, recordID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM records WHERE id = $1`, gone); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `UPDATE bios_passwords SET problem = '', problem_at = NULL WHERE record_id = $1`, recordID); err != nil {
			return err // why the item can't set one, as another computer said: not this one's
		}
		rec.ComputerID = computerID
		saved, changed, err := saveRecord(ctx, tx, accountID, companyID, rec, nil, now)
		if err != nil {
			return err
		}
		details := map[string]any{"record": saved.ID, "computer": saved.ComputerID, "changed": changed}
		if gone != "" {
			details["replaced"] = gone // its own, as its enrollment made it
		}
		if moved != nil {
			details["bios_password"] = moved
		}
		return entry(ctx, tx, accountID, companyID, "record.set", details)
	})
}
