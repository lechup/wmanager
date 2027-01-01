// Package accounts keeps the accounts, the companies and who belongs to which, with every change in the audit log.
package accounts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/notices"
	"github.com/lechup/wmanager/server/internal/store"
)

// Roles in a company.
const (
	RoleAdmin  = "admin"
	RolePerson = "person"
)

// Errors.
var (
	ErrNotOwner = errors.New("accounts: only the owner of the server can do that")
	// ErrSSOAccount is an account of a company's SSO connection put into another company.
	ErrSSOAccount = errors.New("accounts: an account of a company's SSO connection is that company's only")
	// ErrPasskeyOnly: an employee's account of a passkey alone is never a member (v1.5, part 44d-2)
	ErrPasskeyOnly = errors.New("accounts: an employee's account of a passkey alone is no company's member")
	ErrExists      = errors.New("accounts: it exists already")
	ErrBadEmail    = errors.New("accounts: not an e-mail address")
	ErrBadName     = errors.New("accounts: a name of 1 to 100 printable characters")
	ErrBadRole     = errors.New("accounts: the role is admin or person")
	ErrNoAccount   = errors.New("accounts: no such account")
	ErrNoCompany   = errors.New("accounts: no such company")
)

// Actor is who makes a change: "system" for the server's own commands, or an account.
type Actor struct {
	AccountID string // "" for the system
}

// SystemActor is the server's command line (e.g. making the first owner).
var SystemActor = Actor{}

func (a Actor) String() string {
	if a.AccountID == "" {
		return "system"
	}
	return "account:" + a.AccountID
}

func checkEmail(e string) error {
	at := strings.IndexByte(e, '@')
	if at < 1 || at != strings.LastIndexByte(e, '@') || at == len(e)-1 || len(e) > 254 ||
		strings.ContainsFunc(e, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return ErrBadEmail
	}
	return nil
}

func checkName(n string, allowEmpty bool) error {
	if (n == "" && allowEmpty) ||
		(n != "" && len([]rune(n)) <= 100 && !strings.ContainsFunc(n, unicode.IsControl) && strings.TrimSpace(n) == n) {
		return nil
	}
	return ErrBadName
}

func uniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// isOwner checks, inside the transaction, that the actor is the owner of the server.
func isOwner(ctx context.Context, tx pgx.Tx, a Actor) error {
	if a.AccountID == "" {
		return nil
	}
	var owner bool
	err := tx.QueryRow(ctx, `SELECT is_owner FROM accounts WHERE id = $1 AND NOT disabled`, a.AccountID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !owner) {
		return ErrNotOwner
	}
	return err
}

// IsOwner checks, within a transaction, that an account is the owner of the server (and not disabled): ErrNotOwner
// when not (and for no account).
func IsOwner(ctx context.Context, tx pgx.Tx, accountID string) error {
	if accountID == "" {
		return ErrNotOwner
	}
	return isOwner(ctx, tx, Actor{AccountID: accountID})
}

// CreateAccount makes an account. Only the owner of the server, or the server's own command line, makes
// accounts. The second factor is set up at the first sign-in.
func CreateAccount(ctx context.Context, s *store.Store, by Actor, email, name, password string, owner bool) (string, error) {
	email = auth.NormalizeEmail(email)
	if err := checkEmail(email); err != nil {
		return "", err
	}
	if err := checkName(name, true); err != nil {
		return "", err
	}
	hash, err := auth.HashPassword(ctx, password)
	if err != nil {
		return "", err
	}
	var id string
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `INSERT INTO accounts (email, name, password_hash, is_owner) VALUES ($1, $2, $3, $4)
		                         RETURNING id`, email, name, hash, owner).Scan(&id)
		if uniqueViolation(err) {
			return ErrExists
		}
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.ServerChain, "", by.String(), "account.create",
			map[string]any{"account": id, "email": email, "owner": owner})
		return err
	})
	return id, err
}

// CreateCompany makes a company. Only the owner of the server makes companies.
func CreateCompany(ctx context.Context, s *store.Store, by Actor, name string) (string, error) {
	if err := checkName(name, false); err != nil {
		return "", err
	}
	var id string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ($1) RETURNING id`, name).Scan(&id)
		if uniqueViolation(err) {
			return ErrExists
		}
		if err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", by.String(), "company.create",
			map[string]any{"company": id, "name": name}); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(id), id, by.String(), "company.create",
			map[string]any{"name": name})
		return err
	})
	return id, err
}

// AddMember gives an account a role in a company, or changes it. Only the owner of the server does it in stage
// 1; a company's administrators come with the panel.
func AddMember(ctx context.Context, s *store.Store, by Actor, companyID, accountID, role string) error {
	if role != RoleAdmin && role != RolePerson {
		return ErrBadRole
	}
	if !isUUID(accountID) {
		return ErrNoAccount
	}
	if !isUUID(companyID) {
		return ErrNoCompany
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		var email string
		var ssoCompany, ssoConn *string
		var isSSO, alone bool
		// The account locked first, then read by a statement of its own (read committed: a link to SSO committed while
		// this waited is seen), as a link checks the account's other companies with it locked (v1.3, requirement 20a)
		if _, err := tx.Exec(ctx, `SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE`, accountID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT a.email, a.sso, a.sso_connection::text, c.company_id::text, a.passkey_only FROM accounts a
		                            LEFT JOIN sso_connections c ON c.id = a.sso_connection
		                            WHERE a.id = $1`, accountID).Scan(&email, &isSSO, &ssoConn, &ssoCompany, &alone); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNoAccount
			}
			return err
		}
		if alone {
			return ErrPasskeyOnly
		}
		// An account of a company's SSO connection is that company's only: its provider taken over opens no other
		// (v1.3, requirement 20)
		if (ssoCompany != nil && *ssoCompany != companyID) || (isSSO && ssoConn == nil) {
			return ErrSSOAccount
		}
		var closed bool
		if err := tx.QueryRow(ctx, `SELECT closed_at IS NOT NULL FROM companies WHERE id = $1`, companyID).Scan(&closed); errors.Is(err, pgx.ErrNoRows) {
			return ErrNoCompany
		} else if err != nil {
			return err
		}
		if closed { // (v1.3, requirement 26c: opened again first)
			return ErrClosed
		}
		// Set by hand: an SSO connection's mapping no longer changes it (v1.3, requirement 20)
		if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, $3)
		                           ON CONFLICT (account_id, company_id) DO UPDATE SET role = excluded.role, sso_connection = NULL`,
			accountID, companyID, role); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, by.String(), "member.set",
			map[string]any{"account": accountID, "email": email, "role": role})
		return err
	})
}

// Company is a company an account belongs to.
type Company struct {
	ID, Name, Role string
	Removal        *Removal // its removal announced by the owner of the server, nil when not
}

// Removal is a company's removal announced by the owner of the server, and its closing (v1.3, requirement 26c).
type Removal struct {
	AnnouncedAt time.Time
	CloseOn     time.Time  // the closing date planned, which the company's administrators are told (UTC midnight)
	ClosedAt    *time.Time // closed by the owner (the database's time), nil while it isn't
}

// DeleteAfter is how long a closed company is kept, the owner able to open it again, before it is deleted.
const DeleteAfter = 7 * 24 * time.Hour

// CloseDate is the closing date planned, as YYYY-MM-DD.
func (r *Removal) CloseDate() string { return r.CloseOn.Format(time.DateOnly) }

// DeleteAt is when a closed company is deleted (zero for one not closed).
func (r *Removal) DeleteAt() time.Time {
	if r.ClosedAt == nil {
		return time.Time{}
	}
	return r.ClosedAt.Add(DeleteAfter)
}

// Closes says whether the company may be closed on the day of the time given (UTC): from its closing date planned on.
func (r *Removal) Closes(now time.Time) bool {
	return r.ClosedAt == nil && !now.UTC().Before(r.CloseOn)
}

// removal reads a company's announcement and closing from their three columns.
func removal(at, on, closed *time.Time) *Removal {
	if at == nil || on == nil {
		return nil
	}
	return &Removal{AnnouncedAt: *at, CloseOn: *on, ClosedAt: closed}
}

// Closed says whether the company is closed.
func (c Company) Closed() bool { return c.Removal != nil && c.Removal.ClosedAt != nil }

// CompaniesOf lists the companies of an account. (The tables of companies and memberships have no row-level
// security: they hold no company's data.)
func CompaniesOf(ctx context.Context, s *store.Store, accountID string) ([]Company, error) {
	var out []Company
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.id, c.name, m.role, c.removal_announced_at, c.removal_close_on, c.closed_at
		                            FROM memberships m JOIN companies c ON c.id = m.company_id
		                            WHERE m.account_id = $1 ORDER BY c.name`, accountID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanCompany)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("accounts: %w", err)
	}
	return out, nil
}

// Unlock ends an account's lockout after wrong second-factor codes, and its doubling. Only the owner of the
// server, or the server's own command line, does it; a recovery code does it too.
func Unlock(ctx context.Context, s *store.Store, by Actor, email string) error {
	email = auth.NormalizeEmail(email)
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		var id string
		err := tx.QueryRow(ctx, `UPDATE accounts SET failed_codes = 0, lockouts = 0, locked_until = NULL
		                         WHERE email = $1 RETURNING id`, email).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoAccount
		}
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.ServerChain, "", by.String(), "account.unlock",
			map[string]any{"account": id, "email": email})
		return err
	})
}

// Invite makes an account without a password and returns a one-time link token for it, valid for
// auth.SetupLinkValid: its person sets the password and second factor, and the owner never knows them. Only the
// owner of the server invites. now is the clock that the sign-in checks the link with.
func Invite(ctx context.Context, s *store.Store, by Actor, email, name string, now time.Time) (id, token string, err error) {
	email = auth.NormalizeEmail(email)
	if err := checkEmail(email); err != nil {
		return "", "", err
	}
	if err := checkName(name, true); err != nil {
		return "", "", err
	}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `INSERT INTO accounts (email, name) VALUES ($1, $2) RETURNING id`, email, name).Scan(&id)
		if uniqueViolation(err) {
			return ErrExists
		}
		if err != nil {
			return err
		}
		if token, err = auth.CreateSetupLink(ctx, tx, id, now); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.ServerChain, "", by.String(), "account.invite",
			map[string]any{"account": id, "email": email})
		return err
	})
	return id, token, err
}

// AccountInfo is an account as the owner's page lists it.
type AccountInfo struct {
	ID, Email, Name          string
	Owner, Disabled, HasTOTP bool
	Pending                  bool       // no password yet: the setup link hasn't been used
	PasskeyOnly              bool       // an employee's account of a passkey alone (v1.5, part 44d-2)
	LinkExpires              *time.Time // when its setup link stops working, if it has one
	Locked                   bool       // locked now after wrong codes
	// SSO: an account of SSO's; LinkVia the connection (its name) it may be linked to (v1.3, requirement 20a: its
	// e-mail's domain's, approved; not the owner's, nor an account kept for a provider that is down), LinkAllowed until
	// when the owner's consent to link it waits
	SSO         bool
	LinkVia     string
	LinkAllowed *time.Time
}

// List returns every account, for the owner of the server.
func List(ctx context.Context, s *store.Store, by Actor) ([]AccountInfo, error) {
	var out []AccountInfo
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, email, name, is_owner, disabled, totp_secret IS NOT NULL,
		                                   password_hash IS NULL AND NOT sso AND NOT passkey_only,
		                                   (SELECT max(expires_at) FROM setup_links l WHERE l.account_id = a.id),
		                                   coalesce(locked_until > now(), false), a.sso,
		                                   CASE WHEN NOT a.is_owner AND NOT a.disabled AND NOT a.passkey_only
		                                             AND NOT EXISTS (SELECT 1 FROM sso_breakglass b WHERE b.account_id = a.id)
		                                        THEN (SELECT c.name FROM sso_domains d JOIN sso_connections c ON c.id = d.connection_id
		                                              WHERE d.domain = substring(a.email from '@([^@]*)$') AND d.approved_at IS NOT NULL
		                                                AND (NOT a.sso OR a.sso_connection IS NULL OR a.sso_connection = c.id)
		                                                AND (c.company_id IS NULL OR NOT EXISTS (SELECT 1 FROM memberships m
		                                                     WHERE m.account_id = a.id AND m.company_id <> c.company_id))) END,
		                                   (SELECT k.expires_at FROM sso_link_consents k WHERE k.account_id = a.id AND k.expires_at > now()),
		                                   a.passkey_only
		                            FROM accounts a ORDER BY email`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (AccountInfo, error) {
			var a AccountInfo
			var via *string
			err := r.Scan(&a.ID, &a.Email, &a.Name, &a.Owner, &a.Disabled, &a.HasTOTP, &a.Pending, &a.LinkExpires,
				&a.Locked, &a.SSO, &via, &a.LinkAllowed, &a.PasskeyOnly)
			if via != nil {
				a.LinkVia = *via
			}
			return a, err
		})
		return err
	})
	return out, err
}

// RemovePasskeyOnly removes an employee's account of a passkey alone, for the owner of the server (v1.5, part 44d-2,
// decided 2027-01-01: an e-mail a company's administrator took for one, freed for an account of its own): its
// bindings go, each company's log saying so (employee.unbind), and the server's (account.remove). The owner types its
// e-mail (ErrRemoveEmail when another). ErrNoAccount for an account that isn't one.
func RemovePasskeyOnly(ctx context.Context, s *store.Store, by Actor, accountID, typed string) error {
	if !isUUID(accountID) {
		return ErrNoAccount
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		var email string
		if err := tx.QueryRow(ctx, `SELECT email FROM accounts WHERE id = $1 AND passkey_only FOR UPDATE`, accountID).Scan(&email); errors.Is(err, pgx.ErrNoRows) {
			return ErrNoAccount
		} else if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(typed), email) {
			return ErrRemoveEmail
		}
		rows, err := tx.Query(ctx, `DELETE FROM employee_accounts WHERE account_id = $1 RETURNING company_id::text, employee_id::text`, accountID)
		if err != nil {
			return err
		}
		type gone struct{ company, employee string }
		bound, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (gone, error) {
			var g gone
			return g, r.Scan(&g.company, &g.employee)
		})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM accounts WHERE id = $1`, accountID); err != nil {
			return err
		}
		for _, g := range bound {
			if _, err := audit.Append(ctx, tx, audit.CompanyChain(g.company), g.company, by.String(), "employee.unbind",
				map[string]any{"employee": g.employee, "why": "account removed by the server's owner"}); err != nil {
				return err
			}
		}
		_, err = audit.Append(ctx, tx, audit.ServerChain, "", by.String(), "account.remove",
			map[string]any{"account": accountID, "email": email, "passkey_only": true, "why": "by the owner"})
		return err
	})
}

// AllCompanies returns every company, for the owner of the server (names only, not their data).
func AllCompanies(ctx context.Context, s *store.Store, by Actor) ([]Company, error) {
	var out []Company
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, name, '', removal_announced_at, removal_close_on, closed_at FROM companies ORDER BY name`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanCompany)
		return err
	})
	return out, err
}

// scanCompany reads a company: its id, name, role and the three columns of its announcement and closing.
func scanCompany(r pgx.CollectableRow) (Company, error) {
	var c Company
	var at, on, closed *time.Time
	err := r.Scan(&c.ID, &c.Name, &c.Role, &at, &on, &closed)
	c.Removal = removal(at, on, closed)
	return c, err
}

// The days the closing date of a company's removal is from the day it is announced on (UTC): at least a week, for
// the company's administrators to take wmanager off its computers and export what they keep.
const (
	MinCloseDays = 7
	MaxCloseDays = 365
)

// ErrCloseDate is a closing date too soon or too far; ErrNotAnnounced what needs a removal announced (the export).
var (
	ErrCloseDate    = fmt.Errorf("accounts: the closing date is %d to %d days on", MinCloseDays, MaxCloseDays)
	ErrNotAnnounced = errors.New("accounts: the company's removal isn't announced")
	ErrNotAdmin     = errors.New("accounts: only the company's administrators can do that")
	ErrClosed       = errors.New("accounts: the company is closed")
	ErrCloseName    = errors.New("accounts: the name typed isn't the company's")
	ErrNotYet       = errors.New("accounts: the company closes from its closing date planned on")
	ErrRemoveEmail  = errors.New("accounts: the e-mail typed isn't the account's")
)

// AnnounceRemoval announces a company's removal, with the closing date planned, or changes the date of one announced:
// its administrators get an e-mail, its receivers a company event (a trigger), both chains an entry. Only the owner
// of the server does it. The same date again changes nothing.
func AnnounceRemoval(ctx context.Context, s *store.Store, by Actor, companyID string, closeOn, now time.Time) error {
	if !isUUID(companyID) {
		return ErrNoCompany
	}
	y, m, d := closeOn.Date()
	closeOn = time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	y, m, d = now.UTC().Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	bad := closeOn.Before(today.AddDate(0, 0, MinCloseDays)) || closeOn.After(today.AddDate(0, 0, MaxCloseDays))
	date := closeOn.Format(time.DateOnly)
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		var name string
		var was, closed *time.Time
		err := tx.QueryRow(ctx, `SELECT name, removal_close_on, closed_at FROM companies WHERE id = $1 FOR NO KEY UPDATE`,
			companyID).Scan(&name, &was, &closed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoCompany
		}
		if err != nil {
			return err
		}
		if closed != nil {
			return ErrClosed
		}
		if was != nil && was.Equal(closeOn) {
			return nil // (a form sent twice, even once the date is less than a week on)
		}
		if bad {
			return ErrCloseDate
		}
		if _, err := tx.Exec(ctx, `UPDATE companies SET removal_announced_at = coalesce(removal_announced_at, $2),
		                                                removal_close_on = $3 WHERE id = $1`, companyID, now, closeOn); err != nil {
			return err
		}
		// (a date changed: the one before too)
		details := map[string]any{"close_on": date}
		server := map[string]any{"company": companyID, "name": name, "close_on": date}
		if was != nil {
			details["was"] = was.Format(time.DateOnly)
			server["was"] = details["was"]
		}
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", by.String(), "company.removal_announced", server); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, by.String(), "company.removal_announced",
			details); err != nil {
			return err
		}
		return notices.Add(ctx, tx, companyID, "removal.announced", map[string]string{"date": date}, now)
	})
}

// WithdrawRemoval withdraws a company's removal announced: its administrators get an e-mail, its receivers a company
// event, both chains an entry. Only the owner of the server does it. One not announced changes nothing.
func WithdrawRemoval(ctx context.Context, s *store.Store, by Actor, companyID string, now time.Time) error {
	if !isUUID(companyID) {
		return ErrNoCompany
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		var name string
		var at, closed *time.Time
		err := tx.QueryRow(ctx, `SELECT name, removal_announced_at, closed_at FROM companies WHERE id = $1 FOR NO KEY UPDATE`,
			companyID).Scan(&name, &at, &closed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoCompany
		}
		if err != nil {
			return err
		}
		if closed != nil {
			return ErrClosed // (opened again instead)
		}
		if at == nil {
			return nil // (a form sent twice)
		}
		if _, err := tx.Exec(ctx, `UPDATE companies SET removal_announced_at = NULL, removal_close_on = NULL WHERE id = $1`,
			companyID); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", by.String(), "company.removal_withdrawn",
			map[string]any{"company": companyID, "name": name}); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, by.String(), "company.removal_withdrawn",
			map[string]any{}); err != nil {
			return err
		}
		return notices.Add(ctx, tx, companyID, "removal.withdrawn", nil, now)
	})
}

// Announced checks in a transaction that the company's removal is announced (ErrNotAnnounced) and the company not
// closed (ErrClosed): what only its export does. (Not held: a withdrawal or the closing at the same moment lets an
// export started before it end.)
func Announced(ctx context.Context, tx pgx.Tx, companyID string) error {
	var at, closed *time.Time
	err := tx.QueryRow(ctx, `SELECT removal_announced_at, closed_at FROM companies WHERE id = $1`, companyID).Scan(&at, &closed)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoCompany
	}
	if err != nil {
		return err
	}
	if closed != nil {
		return ErrClosed
	}
	if at == nil {
		return ErrNotAnnounced
	}
	return nil
}

// CloseCompany closes a company whose removal is announced, from its closing date planned on (the database's day,
// UTC), the name typed its own: its members can't open it, its computers and API tokens are refused, its receivers
// stop after its company event "closed" (a trigger); its administrators get an e-mail, both chains an entry. The time
// of closing is the database's. Only the owner of the server does it; one closed already changes nothing.
func CloseCompany(ctx context.Context, s *store.Store, by Actor, companyID, typed string, now time.Time) error {
	if !isUUID(companyID) {
		return ErrNoCompany
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		var name string
		var on, closed *time.Time
		var due bool
		err := tx.QueryRow(ctx, `SELECT name, removal_close_on, closed_at, coalesce((now() AT TIME ZONE 'UTC')::date >= removal_close_on, false)
		                         FROM companies WHERE id = $1 FOR NO KEY UPDATE`, companyID).Scan(&name, &on, &closed, &due)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrNoCompany
		case err != nil:
			return err
		case closed != nil:
			return nil // (a form sent twice)
		case on == nil:
			return ErrNotAnnounced
		case strings.TrimSpace(typed) != name:
			return ErrCloseName
		case !due:
			return ErrNotYet
		}
		// The entries first, the closing last: its event "closed" is the last of the company's its receivers get, after
		// the company chain's entry (the time of closing is the transaction's, which the trigger sets too)
		var at time.Time
		if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&at); err != nil {
			return err
		}
		deleted := at.Add(DeleteAfter).UTC()
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", by.String(), "company.closed",
			map[string]any{"company": companyID, "name": name, "deleted_after": deleted.Format(time.RFC3339)}); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, by.String(), "company.closed",
			map[string]any{"deleted_after": deleted.Format(time.RFC3339)}); err != nil {
			return err
		}
		// A company with a Loki of its own is told the server doesn't delete its lines there (decided 2026-12-16)
		kind := "removal.closed"
		var own bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM company_loki WHERE company_id = $1)`, companyID).Scan(&own); err != nil {
			return err
		} else if own {
			kind = "removal.closedloki"
		}
		if err := notices.Add(ctx, tx, companyID, kind,
			map[string]string{"deleted_after": deleted.Format("2006-01-02 15:04 UTC")}, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE companies SET closed_at = now() WHERE id = $1`, companyID)
		return err
	})
}

// ReopenCompany opens a closed company again, before it is deleted: it works as before, its removal no longer
// announced (the owner may announce it again); its administrators get an e-mail, its receivers a company event, both
// chains an entry. Only the owner of the server does it; one not closed changes nothing.
func ReopenCompany(ctx context.Context, s *store.Store, by Actor, companyID string, now time.Time) error {
	if !isUUID(companyID) {
		return ErrNoCompany
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		var name string
		var closed *time.Time
		err := tx.QueryRow(ctx, `SELECT name, closed_at FROM companies WHERE id = $1 FOR NO KEY UPDATE`, companyID).Scan(&name, &closed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoCompany
		}
		if err != nil {
			return err
		}
		if closed == nil {
			return nil // (a form sent twice)
		}
		if _, err := tx.Exec(ctx, `UPDATE companies SET closed_at = NULL, removal_announced_at = NULL, removal_close_on = NULL
		                           WHERE id = $1`, companyID); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", by.String(), "company.reopened",
			map[string]any{"company": companyID, "name": name}); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, by.String(), "company.reopened",
			map[string]any{}); err != nil {
			return err
		}
		return notices.Add(ctx, tx, companyID, "removal.reopened", nil, now)
	})
}

// Exported writes to the company's audit log, before its data goes out, that one of its administrators exported it
// while its removal is announced (company.exported; v1.3, requirement 26c).
func Exported(ctx context.Context, s *store.Store, accountID, companyID string) error {
	if !isUUID(companyID) {
		return ErrNoCompany
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var role string
		err := tx.QueryRow(ctx, `SELECT m.role FROM memberships m JOIN accounts a ON a.id = m.account_id
		                         WHERE m.account_id = $1 AND m.company_id = $2 AND NOT a.disabled`, accountID, companyID).Scan(&role)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && role != RoleAdmin {
			return ErrNotAdmin
		}
		if err != nil {
			return err
		}
		if err := Announced(ctx, tx, companyID); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "company.exported", map[string]any{})
		return err
	})
}

// Member is an account in a company.
type Member struct {
	AccountID, Email, Name, Role string
	SSO                          bool // an account from SSO (else a password's)
}

// Members lists a company's members, for one of its members.
func Members(ctx context.Context, s *store.Store, accountID, companyID string) ([]Member, error) {
	var out []Member
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships WHERE account_id = $1 AND company_id = $2)`,
			accountID, companyID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrNoCompany
		}
		rows, err := tx.Query(ctx, `SELECT a.id, a.email, a.name, m.role, a.sso FROM memberships m JOIN accounts a ON a.id = m.account_id
		                            WHERE m.company_id = $1 ORDER BY a.email`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Member, error) {
			var m Member
			return m, r.Scan(&m.AccountID, &m.Email, &m.Name, &m.Role, &m.SSO)
		})
		return err
	})
	return out, err
}

// isUUID checks the form of an id from a form, so a wrong one is "not found" rather than a database error.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f'):
			return false
		}
	}
	return true
}

// ErrNotPending means the account has set its password already, so a setup link would do nothing.
var ErrNotPending = errors.New("accounts: the account is set up already")

// NewLink makes a new one-time setup link for an account that hasn't used its link yet (lost or expired),
// replacing the old one. Only the owner of the server does it.
func NewLink(ctx context.Context, s *store.Store, by Actor, accountID string, now time.Time) (email, token string, err error) {
	if !isUUID(accountID) {
		return "", "", ErrNoAccount
	}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := isOwner(ctx, tx, by); err != nil {
			return err
		}
		var pending bool
		err := tx.QueryRow(ctx, `SELECT email, password_hash IS NULL AND NOT sso AND NOT passkey_only FROM accounts WHERE id = $1 FOR UPDATE`, accountID).
			Scan(&email, &pending)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoAccount
		}
		if err != nil {
			return err
		}
		if !pending {
			return ErrNotPending
		}
		if token, err = auth.CreateSetupLink(ctx, tx, accountID, now); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.ServerChain, "", by.String(), "account.newlink",
			map[string]any{"account": accountID, "email": email})
		return err
	})
	return email, token, err
}
