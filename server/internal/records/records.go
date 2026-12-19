// Package records is a company's hardware records, its employees and its sites (v1.3, requirement 35; docs/v1.3.md
// "35 Hardware records, the employees and the sites"). They are the server's alone: nothing a computer acts on, so
// not signed. The company's administrators edit them, each change in the company's audit log naming what changed
// (not the values, and employees by their id); a person with the right "data" sees the records of the computers of
// their units. A record outlives its computer's enrollment: removing the computer keeps it, by its serial number.
package records

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// Errors.
var (
	// ErrNotAdmin is an account that isn't one of the company's administrators.
	ErrNotAdmin = chains.ErrNotAdmin
	// ErrNotMember is an account that isn't one of the company's members.
	ErrNotMember = chains.ErrNotMember
	// ErrNotFound is a site, an employee, a record or a computer that isn't the company's.
	ErrNotFound = errors.New("records: not found")
	// ErrAccountTaken is a Windows account another employee who hasn't left has.
	ErrAccountTaken = errors.New("records: another employee has that Windows account")
	// ErrAccountMade is a change of a Windows account wmanager made already.
	ErrAccountMade = errors.New("records: the Windows account was made, its name stays")
	// ErrLeaveDated is a change of the date of a leave whose jobs are drafted or ran (v1.3, 31b): the copies'
	// folders are named by it.
	ErrLeaveDated = errors.New("records: the employee's leave started, its date stays")
	// ErrNameTaken is a site's name the company has already.
	ErrNameTaken = errors.New("records: the company has a site of that name")
	// ErrComputerTaken is a computer that has a record already.
	ErrComputerTaken = errors.New("records: the computer has a record already")
	// ErrInUse is a site an employee, a record or a network still names.
	ErrInUse = errors.New("records: the site is in use")
	// ErrBIOSPasswordHeld is a record without a computer that holds a BIOS password, the only copy, removed without
	// saying it goes with it (v1.4, part 33c-2; decided 2026-12-19: the panel asks, the API refuses).
	ErrBIOSPasswordHeld = errors.New("records: the record holds a computer's BIOS password, the only copy")
)

// BadError is a field that isn't right: its name (a key of the panel's texts: records.field.<Field>).
type BadError struct{ Field string }

func (e *BadError) Error() string { return "records: " + e.Field + " isn't right" }

func bad(field string) error { return &BadError{Field: field} }

// Site is one of the company's places (an office, a warehouse): its own list, not wmanager's groups.
type Site struct {
	ID, Name, Notes string
}

// Employee is one of the company's employees: not an account of the panel (one may be linked, PanelAccount, for
// remote work). Account is the local Windows account they get (requirement 31), fixed once made (AccountMade).
type Employee struct {
	ID, Name, Email, Account, SiteID, PanelAccount, Notes string
	AccountMade                                           bool
	Joined, Left                                          *time.Time // dates (UTC midnight)
}

// Record is a piece of equipment: an enrolled computer's (ComputerID), or one by its serial number alone. Serial and
// Model are the inventory's for an enrolled computer (kept for when it is removed), typed for one that isn't.
type Record struct {
	ID, ComputerID, ComputerName, Serial, Model, EmployeeID, SiteID string
	AssetTag, Supplier, Invoice, Notes                              string
	Purchased, WarrantyUntil                                        *time.Time // dates (UTC midnight)
	SetAt                                                           time.Time
	LastUser                                                        string // the inventory's last signed-in user (read only)
}

// Holder is a time an employee had a record's equipment (Until nil: has it now).
type Holder struct {
	EmployeeID, Name string
	Since            time.Time
	Until            *time.Time
}

// Holding is a time an employee had a piece of equipment (Until nil: has it now).
type Holding struct {
	RecordID, ComputerID, ComputerName, Serial, Model string
	Since                                             time.Time
	Until                                             *time.Time
}

// Account is an employee's Windows account on a computer as its newest inventory tells it (v1.3, requirement 31:
// the local accounts whose description holds the employee's mark): enabled, and whether it has no password of the
// employee's own yet ("password not required", as employee-join leaves it until the payload's hourly run sees one),
// since when as far as the inventory knows.
type Account struct {
	ComputerID, ComputerName, Name string
	Enabled, NoPassword            bool
	Since                          time.Time // the last change of its enabled, mark or "password required" (or the first report)
}

// MaxAccountsShown is the most of an employee's accounts the employee's page lists: the inventories are the computers'
// own words, and a hacked one could have thousands.
const MaxAccountsShown = 100

var (
	// The state's admin_account's rules (verify/state.go, lib/Groups.ps1's Test-WmAccountName): a letter or digit
	// first, then up to 19 letters, digits, ., _ and -, not ending in a dot
	accountName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$`)
	// Windows' own accounts by their English names, which an employee's can't be. Their names are translated in other
	// languages (Administrateur, Gość...): 31's jobs tell them by their RID on the computer, as provisioning does.
	builtIn = []string{"administrator", "guest", "defaultaccount", "wdagutilityaccount", "system", "krbtgt"}
	// What makers put where the serial number belongs (requirement 35's matching by serial ignores them)
	placeholders = []string{"to be filled by o.e.m.", "default string", "system serial number", "none", "n/a", "0",
		"0123456789", "123456789", "not specified", "not applicable", "chassis serial number", "invalid"}
)

// Serial is a serial number as kept: trimmed, and empty for a maker's placeholder.
func Serial(s string) string {
	s = strings.TrimSpace(s)
	if slices.Contains(placeholders, strings.ToLower(s)) || strings.Trim(s, "0 .-") == "" {
		return ""
	}
	return s
}

// CheckAccount checks a Windows account's name for an employee: the rules of the state's admin_account
// (lib/Groups.ps1), never a built-in one, nor an admin_account of the state (adminAccounts: the newest signed one's
// and the next one's, "" for none), which provisioning would take over.
func CheckAccount(name string, adminAccounts ...string) error {
	if !validAccount(name) || slices.Contains(builtIn, strings.ToLower(name)) {
		return bad("account")
	}
	for _, a := range adminAccounts {
		if a != "" && strings.EqualFold(name, a) {
			return bad("account")
		}
	}
	return nil
}

func validAccount(name string) bool {
	return accountName.MatchString(name) && !strings.HasSuffix(name, ".")
}

func text(v string, most int) (string, bool) {
	v = strings.TrimSpace(v)
	return v, utf8.ValidString(v) && utf8.RuneCountInString(v) <= most && !strings.ContainsAny(v, "\x00")
}

func line(v string, least, most int) (string, bool) {
	v, ok := text(v, most)
	return v, ok && utf8.RuneCountInString(v) >= least && !strings.ContainsAny(v, "\r\n\t")
}

// Check checks and cleans a site.
func (s *Site) Check() error {
	var ok bool
	// as a signed state takes a name: a network's site is signed with it (v1.4)
	if s.Name, ok = line(s.Name, 1, 100); !ok || verify.CheckName("name", s.Name) != nil {
		return bad("name")
	}
	if s.Notes, ok = text(s.Notes, 2000); !ok {
		return bad("notes")
	}
	return nil
}

// Check checks and cleans an employee (not the account against the state: CheckAccount).
func (e *Employee) Check() error {
	var ok bool
	if e.Name, ok = line(e.Name, 1, 100); !ok {
		return bad("name")
	}
	if e.Email, ok = line(e.Email, 0, 254); !ok || (e.Email != "" && (!strings.Contains(e.Email[1:max(len(e.Email)-1, 1)], "@") || strings.ContainsAny(e.Email, " <>,;"))) {
		return bad("email")
	}
	if e.Account = strings.TrimSpace(e.Account); e.Account != "" && !validAccount(e.Account) {
		return bad("account")
	}
	if e.Notes, ok = text(e.Notes, 2000); !ok {
		return bad("notes")
	}
	if e.Joined != nil && e.Left != nil && e.Left.Before(*e.Joined) {
		return bad("left")
	}
	return nil
}

// Check checks and cleans a record.
func (r *Record) Check() error {
	var ok bool
	r.Serial = Serial(r.Serial)
	for _, f := range []struct {
		v    *string
		most int
		name string
	}{{&r.Serial, 100, "serial"}, {&r.Model, 200, "model"}, {&r.AssetTag, 64, "asset_tag"}, {&r.Supplier, 200, "supplier"},
		{&r.Invoice, 100, "invoice"}} {
		if *f.v, ok = line(*f.v, 0, f.most); !ok {
			return bad(f.name)
		}
	}
	if r.Notes, ok = text(r.Notes, 2000); !ok {
		return bad("notes")
	}
	if r.ComputerID == "" && r.Serial == "" {
		return bad("serial") // equipment not enrolled is known by its serial number
	}
	return nil
}

func role(ctx context.Context, tx pgx.Tx, accountID, companyID string, admin bool) (string, error) {
	r, err := chains.Role(ctx, tx, accountID, companyID)
	switch {
	case err != nil:
		return "", err
	case r == "":
		return "", ErrNotMember
	case admin && r != "admin":
		return "", ErrNotAdmin
	}
	return r, nil
}

func entry(ctx context.Context, tx pgx.Tx, accountID, companyID, action string, details map[string]any) error {
	return Actor{Account: accountID}.entry(ctx, tx, companyID, action, details)
}

// ErrNotYours is a record of a computer outside an API token's units, or without one for a token without all units.
var ErrNotYours = errors.New("records: a computer outside the token's units")

// Actor is who changes the records: one of the company's administrators (Account), or an API token (Token; v1.3,
// requirement 22), whose right the API checked; its units decide which records it changes, and the employees and the
// sites need all of them.
type Actor struct {
	Account string
	Token   *TokenActor
}

// TokenActor is an API token as the records see it: its id, name and who made it (for the audit log), and its units.
type TokenActor struct {
	ID, Name, MadeBy string
	All              bool                       // all units
	May              func(computer string) bool // a computer of its units
}

// check checks the actor may change the company's records (all: the employees, the sites, any record).
func (a Actor) check(ctx context.Context, tx pgx.Tx, companyID string, all bool) error {
	if a.Token == nil {
		_, err := role(ctx, tx, a.Account, companyID, true)
		return err
	}
	if all && !a.Token.All {
		return ErrNotYours
	}
	return nil
}

// may is the actor's check of a record's computer for saveRecord (nil: any).
func (a Actor) may() func(computer string) bool {
	if a.Token == nil {
		return nil
	}
	return a.mayComputer
}

// mayComputer says whether the actor changes a record of the computer ("": equipment not enrolled, all units only).
func (a Actor) mayComputer(computer string) bool {
	if a.Token == nil || a.Token.All {
		return true
	}
	return computer != "" && a.Token.May != nil && a.Token.May(computer)
}

// setBy is the account a change is set by ("" for a token: the audit log names it).
func (a Actor) setBy() string {
	if a.Token != nil {
		return ""
	}
	return a.Account
}

// entry adds the change to the company's audit log: a token's with its name and who made it.
func (a Actor) entry(ctx context.Context, tx pgx.Tx, companyID, action string, details map[string]any) error {
	actor := "account:" + a.Account
	if a.Token != nil {
		actor = "token:" + a.Token.ID
		details["token_name"], details["token_made_by"] = a.Token.Name, a.Token.MadeBy
	}
	_, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, actor, action, details)
	return err
}

// Sites are the company's sites, by name: a member's to read.
func Sites(ctx context.Context, s *store.Store, accountID, companyID string) ([]Site, error) {
	var out []Site
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, name, notes FROM sites WHERE company_id = $1 ORDER BY lower(name), id`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Site, error) {
			var st Site
			return st, r.Scan(&st.ID, &st.Name, &st.Notes)
		})
		return err
	})
	return out, err
}

// SaveSite adds a site (its ID "") or changes one, as one of the company's administrators asks.
func SaveSite(ctx context.Context, s *store.Store, accountID, companyID string, site Site) (string, error) {
	return SaveSiteBy(ctx, s, Actor{Account: accountID}, companyID, site)
}

// SaveSiteBy is SaveSite by an actor.
func SaveSiteBy(ctx context.Context, s *store.Store, by Actor, companyID string, site Site) (string, error) {
	if err := site.Check(); err != nil {
		return "", err
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := by.check(ctx, tx, companyID, true); err != nil {
			return err
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sites WHERE company_id = $1 AND lower(name) = lower($2) AND id::text <> $3)`,
			companyID, site.Name, site.ID).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return ErrNameTaken
		}
		if site.ID == "" {
			if err := tx.QueryRow(ctx, `INSERT INTO sites (company_id, name, notes) VALUES ($1, $2, $3) RETURNING id`,
				companyID, site.Name, site.Notes).Scan(&site.ID); err != nil {
				return err
			}
		} else if !isUUID(site.ID) {
			return ErrNotFound
		} else if tag, err := tx.Exec(ctx, `UPDATE sites SET name = $3, notes = $4 WHERE company_id = $1 AND id = $2`,
			companyID, site.ID, site.Name, site.Notes); err != nil {
			return err
		} else if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return by.entry(ctx, tx, companyID, "site.set", map[string]any{"site": site.ID, "name": site.Name})
	})
	return site.ID, unique(err)
}

// RemoveSite removes a site no employee, no record and no network names, as one of the company's administrators asks.
func RemoveSite(ctx context.Context, s *store.Store, accountID, companyID, id string) error {
	return RemoveSiteBy(ctx, s, Actor{Account: accountID}, companyID, id)
}

// RemoveSiteBy is RemoveSite by an actor.
func RemoveSiteBy(ctx context.Context, s *store.Store, by Actor, companyID, id string) error {
	if !isUUID(id) {
		return ErrNotFound
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := by.check(ctx, tx, companyID, true); err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM employees WHERE company_id = $2 AND site_id = $1)
		                            OR EXISTS (SELECT 1 FROM records WHERE company_id = $2 AND site_id = $1)
		                            OR EXISTS (SELECT 1 FROM networks WHERE company_id = $2 AND site_id = $1)`,
			id, companyID).Scan(&used); err != nil {
			return err
		}
		if used {
			return ErrInUse
		}
		var name string
		var pe *pgconn.PgError
		if err := tx.QueryRow(ctx, `DELETE FROM sites WHERE company_id = $1 AND id = $2 RETURNING name`, companyID, id).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if errors.As(err, &pe) && pe.Code == "23503" { // named meanwhile (a network given it, say)
			return ErrInUse
		} else if err != nil {
			return err
		}
		return by.entry(ctx, tx, companyID, "site.remove", map[string]any{"site": id, "name": name})
	})
}

const employeeColumns = `id, name, email, account, account_made, coalesce(site_id::text, ''), coalesce(panel_account::text, ''),
	notes, joined_on, left_on`

func scanEmployee(r pgx.CollectableRow) (Employee, error) {
	var e Employee
	return e, r.Scan(&e.ID, &e.Name, &e.Email, &e.Account, &e.AccountMade, &e.SiteID, &e.PanelAccount, &e.Notes, &e.Joined, &e.Left)
}

// Employees are the company's employees, those who haven't left first, by name: its administrators'.
func Employees(ctx context.Context, s *store.Store, accountID, companyID string) ([]Employee, error) {
	var out []Employee
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+employeeColumns+` FROM employees WHERE company_id = $1
		                            ORDER BY left_on IS NOT NULL, lower(name), id`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanEmployee)
		return err
	})
	return out, err
}

// AccountsOf are the employee's Windows accounts on the company's computers, by their inventories (local ones, as the
// payload acts on), for one of its administrators: by computer, then name, at most MaxAccountsShown.
func AccountsOf(ctx context.Context, s *store.Store, accountID, companyID, id string) ([]Account, error) {
	if !isUUID(id) {
		return nil, ErrNotFound
	}
	var out []Account
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT c.id, c.name, a.key, a.value->'enabled' = 'true'::jsonb, a.value->'password_required' = 'false'::jsonb,
			       greatest(i.first_at, (SELECT max(ch.at) FROM inventory_changes ch
			                             WHERE ch.computer_id = c.id AND ch.company_id = c.company_id
			                               AND ch.path IN (ARRAY['local_accounts', a.key, 'password_required'],
			                                               ARRAY['local_accounts', a.key, 'enabled'],
			                                               ARRAY['local_accounts', a.key, 'employee'])))
			FROM inventories i JOIN computers c ON c.id = i.computer_id AND c.company_id = i.company_id,
			     jsonb_each(CASE WHEN jsonb_typeof(i.inventory->'local_accounts') = 'object' THEN i.inventory->'local_accounts'
			                     ELSE '{}'::jsonb END) a
			WHERE i.company_id = $1 AND jsonb_typeof(a.value) = 'object' AND a.value->>'employee' = replace($2::uuid::text, '-', '')
			  AND coalesce(a.value->>'source', '') IN ('', 'Local')
			ORDER BY c.name, c.id, a.key
			LIMIT $3`, companyID, id, MaxAccountsShown)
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

// EmployeeOf is one of the company's employees, with the equipment they had, the newest first: its administrators'.
func EmployeeOf(ctx context.Context, s *store.Store, accountID, companyID, id string) (Employee, []Holding, error) {
	var e Employee
	var held []Holding
	if !isUUID(id) {
		return e, nil, ErrNotFound
	}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+employeeColumns+` FROM employees WHERE company_id = $1 AND id = $2`, companyID, id)
		if err != nil {
			return err
		}
		if e, err = pgx.CollectExactlyOneRow(rows, scanEmployee); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			SELECT h.record_id, coalesce(r.computer_id, ''), coalesce(c.name, ''), r.serial, r.model, h.since, h.until
			FROM record_holders h JOIN records r ON r.id = h.record_id LEFT JOIN computers c ON c.id = r.computer_id
			WHERE h.company_id = $1 AND h.employee_id = $2 ORDER BY h.since DESC`, companyID, id)
		if err != nil {
			return err
		}
		held, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Holding, error) {
			var h Holding
			return h, r.Scan(&h.RecordID, &h.ComputerID, &h.ComputerName, &h.Serial, &h.Model, &h.Since, &h.Until)
		})
		return err
	})
	return e, held, err
}

// SaveEmployee adds an employee (its ID "") or changes one, as one of the company's administrators asks;
// adminAccounts are the state's admin_accounts (the newest signed one's and the next one's, "" for none), which an
// employee's account can't be. The audit entry names the fields that changed, not their values. An employee who
// leaves (Left set) gives the equipment they hold back.
func SaveEmployee(ctx context.Context, s *store.Store, accountID, companyID string, e Employee, adminAccounts []string, now time.Time) (string, error) {
	return SaveEmployeeBy(ctx, s, Actor{Account: accountID}, companyID, e, adminAccounts, now)
}

// SaveEmployeeBy is SaveEmployee by an actor.
func SaveEmployeeBy(ctx context.Context, s *store.Store, by Actor, companyID string, e Employee, adminAccounts []string,
	now time.Time) (string, error) {
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := by.check(ctx, tx, companyID, true); err != nil {
			return err
		}
		// A token doesn't see the panel's accounts: an employee's link to one stays as it is (saveEmployee keeps it,
		// under the employee's lock)
		saved, changed, err := saveEmployee(ctx, tx, by.setBy(), companyID, e, adminAccounts, by.Token != nil, now)
		e.ID = saved.ID
		if err != nil || changed == nil {
			return err
		}
		return by.entry(ctx, tx, companyID, "employee.set", map[string]any{"employee": e.ID, "changed": changed})
	})
	return e.ID, unique(err)
}

// saveEmployee is SaveEmployee's work in a transaction of an administrator's, without the audit entry: the employee
// as saved, and the fields that changed (nil for none).
// keepPanel keeps an employee's link to a panel's account as it is (an API token's change: it doesn't see them).
func saveEmployee(ctx context.Context, tx pgx.Tx, accountID, companyID string, e Employee, adminAccounts []string, keepPanel bool,
	now time.Time) (Employee, []string, error) {
	if keepPanel {
		e.PanelAccount = ""
	}
	if err := e.Check(); err != nil {
		return e, nil, err
	}
	if e.Left != nil && e.Left.After(now) { // one who leaves later is set as left on the day
		return e, nil, bad("left")
	}
	if e.Account != "" {
		if err := CheckAccount(e.Account, adminAccounts...); err != nil {
			return e, nil, err
		}
	}
	if err := sameCompany(ctx, tx, companyID, e.SiteID, "sites"); err != nil {
		return e, nil, err
	}
	if e.PanelAccount != "" {
		var member bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships WHERE company_id = $1 AND account_id::text = $2)`,
			companyID, e.PanelAccount).Scan(&member); err != nil {
			return e, nil, err
		}
		if !member {
			return e, nil, ErrNotFound
		}
	}
	if e.Account != "" && e.Left == nil {
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM employees WHERE company_id = $1 AND lower(account) = lower($2)
		                            AND left_on IS NULL AND id::text <> $3)`, companyID, e.Account, e.ID).Scan(&taken); err != nil {
			return e, nil, err
		}
		if taken {
			return e, nil, ErrAccountTaken
		}
	}
	var changed []string
	if e.ID == "" {
		if err := tx.QueryRow(ctx, `
			INSERT INTO employees (company_id, name, email, account, site_id, panel_account, notes, joined_on, left_on, created_at)
			VALUES ($1, $2, $3, $4, nullif($5, '')::uuid, nullif($6, '')::uuid, $7, $8, $9, $10) RETURNING id`,
			companyID, e.Name, e.Email, e.Account, e.SiteID, e.PanelAccount, e.Notes, e.Joined, e.Left, now).Scan(&e.ID); err != nil {
			return e, nil, err
		}
		changed = []string{"new"}
	} else {
		if !isUUID(e.ID) {
			return e, nil, ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT `+employeeColumns+` FROM employees WHERE company_id = $1 AND id = $2 FOR UPDATE`, companyID, e.ID)
		if err != nil {
			return e, nil, err
		}
		old, err := pgx.CollectExactlyOneRow(rows, scanEmployee)
		if errors.Is(err, pgx.ErrNoRows) {
			return e, nil, ErrNotFound
		} else if err != nil {
			return e, nil, err
		}
		if old.AccountMade && !strings.EqualFold(old.Account, e.Account) {
			return e, nil, ErrAccountMade
		}
		if old.Left != nil && !sameDate(old.Left, e.Left) {
			if started, err := leaveStarted(ctx, tx, companyID, e.ID); err != nil {
				return e, nil, err
			} else if started {
				return e, nil, ErrLeaveDated
			}
		}
		if keepPanel {
			e.PanelAccount = old.PanelAccount
		}
		changed = employeeChanges(old, e)
		if len(changed) == 0 {
			return e, nil, nil
		}
		if _, err := tx.Exec(ctx, `
			UPDATE employees SET name = $3, email = $4, account = $5, site_id = nullif($6, '')::uuid,
			       panel_account = nullif($7, '')::uuid, notes = $8, joined_on = $9, left_on = $10
			WHERE company_id = $1 AND id = $2`,
			companyID, e.ID, e.Name, e.Email, e.Account, e.SiteID, e.PanelAccount, e.Notes, e.Joined, e.Left); err != nil {
			return e, nil, err
		}
	}
	if e.Left != nil { // what they held goes back; their accounts' drafts go
		if err := dropJoins(ctx, tx, companyID, e.ID, now); err != nil {
			return e, nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE records SET employee_id = NULL, set_at = $3, set_by = nullif($4, '')::uuid
		                           WHERE company_id = $1 AND employee_id = $2`,
			companyID, e.ID, now, accountID); err != nil {
			return e, nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE record_holders SET until = greatest($3, since) WHERE company_id = $1 AND employee_id = $2 AND until IS NULL`,
			companyID, e.ID, now); err != nil {
			return e, nil, err
		}
	}
	return e, changed, nil
}

func employeeChanges(old, e Employee) []string {
	var out []string
	for _, f := range []struct {
		name string
		same bool
	}{{"name", old.Name == e.Name}, {"email", old.Email == e.Email}, {"account", old.Account == e.Account},
		{"site", old.SiteID == e.SiteID}, {"panel_account", old.PanelAccount == e.PanelAccount}, {"notes", old.Notes == e.Notes},
		{"joined", sameDate(old.Joined, e.Joined)}, {"left", sameDate(old.Left, e.Left)}} {
		if !f.same {
			out = append(out, f.name)
		}
	}
	return out
}

// RemoveEmployee removes an employee's entry, as one of the company's administrators asks: refused while wmanager's
// account of theirs may still be on a computer (AccountMade), which leaving and then removing it ends (requirement 31).
func RemoveEmployee(ctx context.Context, s *store.Store, accountID, companyID, id string) error {
	return RemoveEmployeeBy(ctx, s, Actor{Account: accountID}, companyID, id)
}

// RemoveEmployeeBy is RemoveEmployee by an actor.
func RemoveEmployeeBy(ctx context.Context, s *store.Store, by Actor, companyID, id string) error {
	if !isUUID(id) {
		return ErrNotFound
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := by.check(ctx, tx, companyID, true); err != nil {
			return err
		}
		var made bool
		if err := tx.QueryRow(ctx, `SELECT account_made FROM employees WHERE company_id = $1 AND id = $2 FOR UPDATE`, companyID, id).Scan(&made); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if made {
			return ErrAccountMade
		}
		if _, err := tx.Exec(ctx, `UPDATE records SET employee_id = NULL WHERE company_id = $1 AND employee_id = $2`, companyID, id); err != nil {
			return err
		}
		if err := dropJoins(ctx, tx, companyID, id, time.Now()); err != nil { // their accounts' drafts go with them
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM employees WHERE company_id = $1 AND id = $2`, companyID, id); err != nil {
			return err
		}
		return by.entry(ctx, tx, companyID, "employee.remove", map[string]any{"employee": id})
	})
}

const recordColumns = `r.id, coalesce(r.computer_id, ''), coalesce(c.name, ''), r.serial, r.model, coalesce(r.employee_id::text, ''),
	coalesce(r.site_id::text, ''), r.asset_tag, r.supplier, r.invoice, r.notes, r.purchased_on, r.warranty_until, r.set_at,
	coalesce(i.inventory->>'last_user', '')`

// recordsFrom is where the records' columns come from.
const recordsFrom = ` FROM records r LEFT JOIN computers c ON c.id = r.computer_id LEFT JOIN inventories i ON i.computer_id = r.computer_id `

func scanRecord(row pgx.CollectableRow) (Record, error) {
	var r Record
	return r, row.Scan(recordDest(&r)...)
}

// recordDest is where recordColumns are scanned to.
func recordDest(r *Record) []any {
	return []any{&r.ID, &r.ComputerID, &r.ComputerName, &r.Serial, &r.Model, &r.EmployeeID, &r.SiteID, &r.AssetTag,
		&r.Supplier, &r.Invoice, &r.Notes, &r.Purchased, &r.WarrantyUntil, &r.SetAt, &r.LastUser}
}

// List is the company's records: an administrator's all of them (may nil), a person's those of the computers may
// allows (statements.Scope's "data"), never one of equipment not enrolled. Enrolled computers first, by name.
func List(ctx context.Context, s *store.Store, accountID, companyID string, may func(computer string) bool) ([]Record, error) {
	var out []Record
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		r, err := role(ctx, tx, accountID, companyID, false)
		if err != nil {
			return err
		}
		if r != "admin" && may == nil {
			return ErrNotAdmin
		}
		rows, err := tx.Query(ctx, `SELECT `+recordColumns+recordsFrom+`
		                            WHERE r.company_id = $1 ORDER BY r.computer_id IS NULL, lower(c.name), lower(r.serial), r.id`, companyID)
		if err != nil {
			return err
		}
		all, err := pgx.CollectRows(rows, scanRecord)
		if err != nil {
			return err
		}
		for _, rec := range all {
			if r == "admin" || (rec.ComputerID != "" && may(rec.ComputerID)) {
				out = append(out, rec)
			}
		}
		return nil
	})
	return out, err
}

// Of is a record by its id, or by its computer's (computer set, id ""), for a person as List; found false for none.
func Of(ctx context.Context, s *store.Store, accountID, companyID, id, computer string, may func(computer string) bool) (Record, bool, error) {
	var out Record
	found := false
	if (id == "") == (computer == "") || (id != "" && !isUUID(id)) {
		return out, false, ErrNotFound
	}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		r, err := role(ctx, tx, accountID, companyID, false)
		if err != nil {
			return err
		}
		if r != "admin" && may == nil {
			return ErrNotAdmin
		}
		rows, err := tx.Query(ctx, `SELECT `+recordColumns+recordsFrom+`
		                            WHERE r.company_id = $1 AND (r.id::text = $2 OR r.computer_id = $3)`, companyID, id, computer)
		if err != nil {
			return err
		}
		rec, err := pgx.CollectExactlyOneRow(rows, scanRecord)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		if r == "admin" || (rec.ComputerID != "" && may(rec.ComputerID)) {
			out, found = rec, true
		}
		return nil
	})
	return out, found, err
}

// Save adds a record (its ID "") or changes one, as one of the company's administrators asks. For an enrolled
// computer the serial number and the model are taken from its newest inventory when it gives them. A new holder ends
// the last one's holding and starts theirs. The audit entry names the fields that changed.
func Save(ctx context.Context, s *store.Store, accountID, companyID string, rec Record, now time.Time) (string, error) {
	return SaveBy(ctx, s, Actor{Account: accountID}, companyID, rec, now)
}

// SaveBy is Save by an actor: an API token's records only of its units' computers, both the record's and the one it
// gets (one without a computer with all units only).
func SaveBy(ctx context.Context, s *store.Store, by Actor, companyID string, rec Record, now time.Time) (string, error) {
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := by.check(ctx, tx, companyID, false); err != nil {
			return err
		}
		saved, changed, err := saveRecord(ctx, tx, by.setBy(), companyID, rec, by.may(), now)
		if err != nil || changed == nil {
			rec.ID = saved.ID
			return err
		}
		rec = saved
		return by.entry(ctx, tx, companyID, "record.set", map[string]any{"record": rec.ID, "computer": rec.ComputerID, "changed": changed})
	})
	return rec.ID, unique(err)
}

// saveRecord is Save's work in a transaction of an administrator's, without the audit entry: the record as saved,
// and the fields that changed (nil for none).
// may (nil: any) is whether the actor may change a record of the computer: the record's as it was, read under its lock
// after the employee's (as saveEmployee locks them), and the one it gets.
func saveRecord(ctx context.Context, tx pgx.Tx, accountID, companyID string, rec Record, may func(computer string) bool,
	now time.Time) (Record, []string, error) {
	if rec.ComputerID != "" {
		rec.Serial = "x" // checked below, once the inventory's is known
	}
	if err := rec.Check(); err != nil {
		return rec, nil, err
	}
	if err := sameCompany(ctx, tx, companyID, rec.SiteID, "sites"); err != nil {
		return rec, nil, err
	}
	if err := sameCompany(ctx, tx, companyID, rec.EmployeeID, "employees"); err != nil {
		return rec, nil, err
	}
	if rec.EmployeeID != "" {
		var left bool
		if err := tx.QueryRow(ctx, `SELECT left_on IS NOT NULL FROM employees WHERE id = $1 FOR SHARE`, rec.EmployeeID).Scan(&left); err != nil {
			return rec, nil, err
		}
		if left {
			return rec, nil, bad("employee") // equipment goes to an employee who hasn't left
		}
	}
	if rec.ComputerID != "" {
		if may != nil && !may(rec.ComputerID) { // before anything about the computer is told
			return rec, nil, ErrNotYours
		}
		var serial, model *string
		err := tx.QueryRow(ctx, `SELECT i.inventory->'system'->>'serial', i.inventory->'system'->>'model'
		                         FROM computers c LEFT JOIN inventories i ON i.computer_id = c.id
		                         WHERE c.company_id = $1 AND c.id = $2`, companyID, rec.ComputerID).Scan(&serial, &model)
		if errors.Is(err, pgx.ErrNoRows) {
			return rec, nil, ErrNotFound
		} else if err != nil {
			return rec, nil, err
		}
		rec.Serial, rec.Model = "", "" // the inventory's (a record kept keeps its own while it has none)
		if serial != nil {
			rec.Serial = clip(Serial(*serial), 100)
		}
		if model != nil {
			rec.Model = clip(*model, 200)
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM records WHERE computer_id = $1 AND id::text <> $2)`,
			rec.ComputerID, rec.ID).Scan(&taken); err != nil {
			return rec, nil, err
		}
		if taken {
			return rec, nil, ErrComputerTaken
		}
	}
	var changed []string
	var oldHolder string
	if rec.ID == "" {
		if may != nil && !may(rec.ComputerID) {
			return rec, nil, ErrNotYours
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO records (company_id, computer_id, serial, model, employee_id, site_id, asset_tag, purchased_on, supplier,
			                     invoice, warranty_until, notes, set_at, set_by)
			VALUES ($1, nullif($2, ''), $3, $4, nullif($5, '')::uuid, nullif($6, '')::uuid, $7, $8, $9, $10, $11, $12, $13,
			        nullif($14, '')::uuid)
			RETURNING id`,
			companyID, rec.ComputerID, rec.Serial, rec.Model, rec.EmployeeID, rec.SiteID, rec.AssetTag, rec.Purchased,
			rec.Supplier, rec.Invoice, rec.WarrantyUntil, rec.Notes, now, accountID).Scan(&rec.ID); err != nil {
			return rec, nil, err
		}
		changed = []string{"new"}
	} else {
		if !isUUID(rec.ID) {
			return rec, nil, ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT `+recordColumns+recordsFrom+`
		                            WHERE r.company_id = $1 AND r.id = $2 FOR UPDATE OF r`, companyID, rec.ID)
		if err != nil {
			return rec, nil, err
		}
		old, err := pgx.CollectExactlyOneRow(rows, scanRecord)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && may != nil && !may(old.ComputerID) {
			return rec, nil, ErrNotFound
		} else if err != nil {
			return rec, nil, err
		}
		if old.ComputerID != "" && rec.ComputerID == "" { // a record keeps its computer while it is enrolled
			rec.ComputerID, rec.Serial, rec.Model = old.ComputerID, old.Serial, old.Model
		}
		if rec.ComputerID != "" && rec.Serial == "" { // no inventory yet: what it was known by stays
			rec.Serial = old.Serial
		}
		if rec.ComputerID != "" && rec.Model == "" {
			rec.Model = old.Model
		}
		if may != nil && !may(rec.ComputerID) {
			return rec, nil, ErrNotYours
		}
		oldHolder = old.EmployeeID
		changed = recordChanges(old, rec)
		if len(changed) == 0 {
			return rec, nil, nil
		}
		if _, err := tx.Exec(ctx, `
			UPDATE records SET computer_id = nullif($3, ''), serial = $4, model = $5, employee_id = nullif($6, '')::uuid,
			       site_id = nullif($7, '')::uuid, asset_tag = $8, purchased_on = $9, supplier = $10, invoice = $11,
			       warranty_until = $12, notes = $13, set_at = $14, set_by = nullif($15, '')::uuid
			WHERE company_id = $1 AND id = $2`,
			companyID, rec.ID, rec.ComputerID, rec.Serial, rec.Model, rec.EmployeeID, rec.SiteID, rec.AssetTag, rec.Purchased,
			rec.Supplier, rec.Invoice, rec.WarrantyUntil, rec.Notes, now, accountID); err != nil {
			return rec, nil, err
		}
	}
	if rec.EmployeeID != oldHolder {
		if _, err := tx.Exec(ctx, `UPDATE record_holders SET until = greatest($3, since) WHERE company_id = $1 AND record_id = $2 AND until IS NULL`,
			companyID, rec.ID, now); err != nil {
			return rec, nil, err
		}
		if rec.EmployeeID != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO record_holders (record_id, company_id, employee_id, since) VALUES ($1, $2, $3, $4)`,
				rec.ID, companyID, rec.EmployeeID, now); err != nil {
				return rec, nil, err
			}
		}
	}
	return rec, changed, nil
}

func recordChanges(old, r Record) []string {
	var out []string
	for _, f := range []struct {
		name string
		same bool
	}{{"computer", old.ComputerID == r.ComputerID}, {"serial", old.Serial == r.Serial}, {"model", old.Model == r.Model},
		{"employee", old.EmployeeID == r.EmployeeID}, {"site", old.SiteID == r.SiteID}, {"asset_tag", old.AssetTag == r.AssetTag},
		{"purchased", sameDate(old.Purchased, r.Purchased)}, {"supplier", old.Supplier == r.Supplier},
		{"invoice", old.Invoice == r.Invoice}, {"warranty", sameDate(old.WarrantyUntil, r.WarrantyUntil)}, {"notes", old.Notes == r.Notes}} {
		if !f.same {
			out = append(out, f.name)
		}
	}
	return out
}

// Remove removes a record, with its holders' history, as one of the company's administrators asks; one without a
// computer that holds a BIOS password only when the administrator said it goes with it (else ErrBIOSPasswordHeld).
func Remove(ctx context.Context, s *store.Store, accountID, companyID, id string, dropBIOSPassword bool) error {
	return remove(ctx, s, Actor{Account: accountID}, companyID, id, dropBIOSPassword)
}

// RemoveBy is Remove by an actor: an API token's records only of its units' computers, and none holding the only copy
// of a BIOS password (ErrBIOSPasswordHeld).
func RemoveBy(ctx context.Context, s *store.Store, by Actor, companyID, id string) error {
	return remove(ctx, s, by, companyID, id, false)
}

func remove(ctx context.Context, s *store.Store, by Actor, companyID, id string, dropBIOSPassword bool) error {
	if !isUUID(id) {
		return ErrNotFound
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := by.check(ctx, tx, companyID, false); err != nil {
			return err
		}
		// (A record of a computer outside a token's units is "not found")
		var computer string
		var password bool
		if err := tx.QueryRow(ctx, `SELECT coalesce(r.computer_id, ''), EXISTS (SELECT 1 FROM bios_passwords b WHERE b.record_id = r.id
		                                   AND (b.current_id <> '' OR b.pending_id <> ''))
		                            FROM records r WHERE r.company_id = $1 AND r.id = $2 FOR UPDATE OF r`,
			companyID, id).Scan(&computer, &password); errors.Is(err, pgx.ErrNoRows) || err == nil && !by.mayComputer(computer) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		details := map[string]any{"record": id, "computer": computer}
		if computer != "" {
			// An enrolled computer has a record (v1.4, part 33c-1): an empty one in its place, with its BIOS password,
			// which its BIOS keeps (part 33c-2)
			var fresh string
			if _, err := tx.Exec(ctx, `UPDATE records SET computer_id = NULL WHERE id = $1`, id); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `INSERT INTO records (company_id, computer_id, set_at) VALUES ($1, $2, now()) RETURNING id`,
				companyID, computer).Scan(&fresh); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE bios_passwords SET record_id = $2 WHERE record_id = $1`, id, fresh); err != nil {
				return err
			}
			details["new"] = fresh
		} else if password {
			if !dropBIOSPassword {
				return ErrBIOSPasswordHeld
			}
			details["bios_password"] = "removed" // gone with it, as the administrator said
		}
		if _, err := tx.Exec(ctx, `DELETE FROM records WHERE company_id = $1 AND id = $2`, companyID, id); err != nil {
			return err
		}
		return by.entry(ctx, tx, companyID, "record.remove", details)
	})
}

// HoldersOf is who had a record's equipment, the newest first: the company's administrators'.
func HoldersOf(ctx context.Context, s *store.Store, accountID, companyID, recordID string) ([]Holder, error) {
	var out []Holder
	if !isUUID(recordID) {
		return nil, ErrNotFound
	}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT h.employee_id, e.name, h.since, h.until FROM record_holders h JOIN employees e ON e.id = h.employee_id
		                            WHERE h.company_id = $1 AND h.record_id = $2 ORDER BY h.since DESC`, companyID, recordID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Holder, error) {
			var h Holder
			return h, r.Scan(&h.EmployeeID, &h.Name, &h.Since, &h.Until)
		})
		return err
	})
	return out, err
}

// AllHolders are the holders of every record of the company, by record (newest first), for one of its
// administrators (the company's export, v1.3, requirement 26c).
func AllHolders(ctx context.Context, s *store.Store, accountID, companyID string) (map[string][]Holder, error) {
	out := map[string][]Holder{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT h.record_id, h.employee_id, e.name, h.since, h.until FROM record_holders h
		                            JOIN employees e ON e.id = h.employee_id
		                            WHERE h.company_id = $1 ORDER BY h.record_id, h.since DESC`, companyID)
		if err != nil {
			return err
		}
		var record string
		var h Holder
		_, err = pgx.ForEachRow(rows, []any{&record, &h.EmployeeID, &h.Name, &h.Since, &h.Until}, func() error {
			out[record] = append(out[record], h)
			h = Holder{}
			return nil
		})
		return err
	})
	return out, err
}

// HolderNames are the names of the employees the records given are assigned to, by id: for a person, who sees the
// records of their units' computers (List) with their employees' names, not the list of employees.
func HolderNames(ctx context.Context, s *store.Store, accountID, companyID string, recs []Record) (map[string]string, error) {
	ids := []string{}
	for _, r := range recs {
		if isUUID(r.EmployeeID) {
			ids = append(ids, r.EmployeeID)
		}
	}
	out := map[string]string{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { // the employees' table is the administrators' to read
		if _, err := role(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text, name FROM employees WHERE company_id = $1 AND id::text = ANY($2)`, companyID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, name string
			if err := rows.Scan(&id, &name); err != nil {
				return err
			}
			out[id] = name
		}
		return rows.Err()
	})
	return out, err
}

// AccountInUse says whether an employee of the company who hasn't left has the Windows account: the state's
// admin_account can't be one (provisioning would take it over).
func AccountInUse(ctx context.Context, s *store.Store, accountID, companyID, name string) (bool, error) {
	var used bool
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if _, err := role(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM employees WHERE company_id = $1 AND account <> '' AND lower(account) = lower($2)
		                         AND (left_on IS NULL OR account_made))`, companyID, name).Scan(&used)
	})
	return used, err
}

// sameCompany checks that a site's or an employee's id ("" for none) is the company's.
func sameCompany(ctx context.Context, tx pgx.Tx, companyID, id, table string) error {
	if id == "" {
		return nil
	}
	if !isUUID(id) {
		return bad(strings.TrimSuffix(table, "s"))
	}
	var ok bool
	if err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE company_id = $1 AND id = $2)`, table),
		companyID, id).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return bad(strings.TrimSuffix(table, "s")) // an employee or a site of another company, or none
	}
	return nil
}

// DropEmpty removes an enrolled computer's record when it is empty (emptyRecord: as its enrollment made it), as the
// computer is removed, in that transaction: a computer that leaves no more than that leaves no record (v1.4, part
// 33c-1), as before every computer had one.
func DropEmpty(ctx context.Context, tx pgx.Tx, companyID, computerID string) error {
	// Locked first: a BIOS password its agent sends meanwhile waits, then counts (part 33c-2)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM records WHERE company_id = $1 AND computer_id = $2 FOR UPDATE`, companyID, computerID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM records x WHERE x.company_id = $1 AND x.computer_id = $2 AND `+emptyRecord, companyID, computerID)
	return err
}

// NoteInventory keeps an enrolled computer's record's serial number and model those of its newest inventory (v1.4,
// part 33c-1: its record made at its enrollment, before its first report), in the transaction that takes the report:
// a record keeps its own while the inventory gives none, as a record saved does. Not audited: the inventory's own
// changes are its history.
func NoteInventory(ctx context.Context, tx pgx.Tx, companyID, computerID string, inventory map[string]any) error {
	system, _ := inventory["system"].(map[string]any)
	serial, _ := system["serial"].(string)
	model, _ := system["model"].(string)
	serial, model = clip(Serial(serial), 100), clip(model, 200)
	if serial == "" && model == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE records SET serial = CASE WHEN $3 <> '' THEN $3 ELSE serial END,
	                               model = CASE WHEN $4 <> '' THEN $4 ELSE model END
	                        WHERE company_id = $1 AND computer_id = $2
	                          AND (serial <> $3 AND $3 <> '' OR model <> $4 AND $4 <> '')`, companyID, computerID, serial, model)
	return err
}

// clip is a value of a computer's own report as a column takes it: one line, at most most characters.
func clip(v string, most int) string {
	v = strings.Join(strings.Fields(strings.ToValidUTF8(strings.ReplaceAll(v, "\x00", ""), "")), " ")
	if r := []rune(v); len(r) > most {
		v = string(r[:most])
	}
	return v
}

// unique turns a unique index's refusal (another transaction took the name, the account or the computer between
// the check and the write) into its error.
func unique(err error) error {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23505" {
		return err
	}
	switch {
	case strings.Contains(pe.ConstraintName, "sites"):
		return ErrNameTaken
	case strings.Contains(pe.ConstraintName, "employees"):
		return ErrAccountTaken
	case strings.Contains(pe.ConstraintName, "records"):
		return ErrComputerTaken
	}
	return err
}

func sameDate(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func isUUID(s string) bool { return uuidRE.MatchString(s) }

// Date reads a date of a form (YYYY-MM-DD; "" for none).
func Date(v string) (*time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, nil
	}
	d, err := time.Parse(time.DateOnly, v)
	if err != nil || d.Year() < 1900 || d.Year() > 2100 {
		return nil, errors.New("records: a date is YYYY-MM-DD")
	}
	return &d, nil
}
