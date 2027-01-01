package records

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/store"
)

// The employee's own statistics (v1.5, part 44d; docs/server.md, "Statistics of the computers' use"; decided
// 2026-12-31): an administrator invites an employee by their e-mail on the list, a link valid InvitationValid and
// once (only its hash kept, a new one replacing it); the account of that e-mail, signed in, takes it, the employee
// then bound to it (in place of an account bound before); the bound account sees the employee's statistics while
// they are on the list and haven't left (their leaving date set, the database removes the binding and an invitation
// waiting: migration 00083's trigger), in a company not closed. The company's audit log names the employee and the
// accounts by their ids, never the e-mail (the log is every member's, the list the administrators').

// InvitationValid is how long an employee's invitation works.
const InvitationValid = 7 * 24 * time.Hour

var (
	// ErrNoInvitation is an invitation unknown, used, expired, or no longer good (the employee's e-mail changed
	// since, or they left).
	ErrNoInvitation = errors.New("records: the invitation is not valid (used, expired or unknown)")
	// ErrNoEmail is an employee with no e-mail on the list, or one who left: not one to invite.
	ErrNoEmail = errors.New("records: the employee has no e-mail on the list, or left")
	// ErrOtherAccount is an invitation taken by an account of another e-mail than the one it went to.
	ErrOtherAccount = errors.New("records: the invitation is for another e-mail address")
	// ErrBoundOther is an account bound to another employee of the company already.
	ErrBoundOther = errors.New("records: the account is another employee's of the company")
	// ErrSSORequired is an invitation of a company requiring SSO taken by a sign-in that doesn't open it (one not
	// through its connection, a passkey alone's): the employee's page would never open (v1.5, part 44d-3)
	ErrSSORequired = errors.New("records: the company requires a sign-in through its SSO, which this one isn't")
)

// Invitation is an invitation as its link's page shows it.
type Invitation struct {
	CompanyID, Company, EmployeeID, Email string
	Expires                               time.Time
	// HasAccount says an account of the e-mail exists, not disabled (one to sign in with and take it)
	HasAccount bool
	// Account is which account the e-mail has: "" none, "panel" one signing in with its password, "passkey" an
	// employee's of a passkey alone (v1.5, part 44d-2), "disabled" one disabled by the server's owner
	Account string
	// SSO says the company has an SSO connection of its own: its employees are bound by it (part 44d-3), no account
	// of a passkey alone is made for them
	SSO  bool
	Name string // the employee's name on the list
	// Bound says the e-mail's account is bound in the company already (to this employee or another): only then does
	// the invitation's passkey replace an account's of a passkey alone (decided 2027-01-01)
	Bound bool
	// SSOName is the name of the company's own SSO connection, SSODomain whether it signs the e-mail in (its domain
	// approved for it): with no account of the e-mail, the invitation's page signs in through it (v1.5, part 44d-3,
	// decided 2027-01-01: an employee of such a company only so; an e-mail outside its domains is corrected on the list,
	// or its domain approved)
	SSOName   string
	SSODomain bool
	// SSORequired says the company requires SSO: it opens to its employees' accounts only through a connection
	// covering it, so no passkey alone is made for them, nor an invitation taken by a sign-in that doesn't open it
	SSORequired bool
	// Unbound says the e-mail's account is one of a passkey alone bound in no company: opening nothing, it is taken
	// for none, removed when the invitation's passkey is begun (as the server removes it within the hour)
	Unbound bool
}

// Replaces says the invitation's passkey replaces the passkeys of the e-mail's account (one of a passkey alone bound
// in the company), else it makes a new account.
func (i Invitation) Replaces() bool { return i.Account == "passkey" && i.Bound }

// Passkey says the invitation's page makes a passkey alone: a new account's, or one replacing the passkeys of an
// account of a passkey alone bound in the company (v1.5, part 44d-2).
func (i Invitation) Passkey() bool {
	return !i.SSO && !i.SSORequired && (i.Account == "" || (i.Account == "passkey" && (i.Bound || i.Unbound)))
}

// Access is how an employee's own statistics stand, for their page: the account bound (its e-mail) and since when,
// and an invitation's expiry (zero for none).
type Access struct {
	Account string
	Bound   time.Time
	Invited time.Time
}

func invitationHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// InviteEmployee makes an employee's invitation to the e-mail on the list, in place of one made before: its token,
// shown or sent once; an administrator's. The audit log's employee.invite names the e-mail.
func InviteEmployee(ctx context.Context, s *store.Store, accountID, companyID, employeeID string, now time.Time) (token, email string, err error) {
	if !isUUID(employeeID) {
		return "", "", ErrNotFound
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	token = base64.RawURLEncoding.EncodeToString(raw)
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		by := Actor{Account: accountID}
		if err := by.check(ctx, tx, companyID, true); err != nil {
			return err
		}
		var left bool
		if err := tx.QueryRow(ctx, `SELECT lower(trim(email)), left_on IS NOT NULL FROM employees WHERE company_id = $1 AND id = $2 FOR UPDATE`,
			companyID, employeeID).Scan(&email, &left); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		// The company's invitations past their time go (each holds an e-mail of the list), after the employee's lock
		// and skipping those another transaction holds (an employee leaving, removed: theirs then)
		if _, err := tx.Exec(ctx, `DELETE FROM employee_invitations WHERE employee_id IN (SELECT employee_id FROM employee_invitations
		                           WHERE company_id = $1 AND expires_at <= $2 FOR UPDATE SKIP LOCKED)`, companyID, now); err != nil {
			return err
		}
		if email == "" || left || !strings.Contains(email, "@") {
			return ErrNoEmail
		}
		if _, err := tx.Exec(ctx, `INSERT INTO employee_invitations (employee_id, company_id, token_hash, email, expires_at, created_at)
		                           VALUES ($1, $2, $3, $4, $5, $6)
		                           ON CONFLICT (employee_id) DO UPDATE SET token_hash = EXCLUDED.token_hash, email = EXCLUDED.email,
		                             expires_at = EXCLUDED.expires_at, created_at = EXCLUDED.created_at`,
			employeeID, companyID, invitationHash(token), email, now.Add(InvitationValid), now); err != nil {
			return err
		}
		return by.entry(ctx, tx, companyID, "employee.invite", map[string]any{"employee": employeeID, "expires": now.Add(InvitationValid).UTC()})
	})
	if err != nil {
		return "", "", err
	}
	return token, email, nil
}

// invitation reads a good invitation of the token (locked to take it, lock).
func invitation(ctx context.Context, tx pgx.Tx, token string, now time.Time, lock bool) (Invitation, error) {
	var i Invitation
	q := `SELECT i.company_id::text, c.name, i.employee_id::text, i.email, i.expires_at, e.name,
	             coalesce((SELECT CASE WHEN a.disabled THEN 'disabled' WHEN a.passkey_only THEN 'passkey' ELSE 'panel' END
	                       FROM accounts a WHERE a.email = i.email), ''),
	             EXISTS (SELECT 1 FROM sso_connections s WHERE s.company_id = i.company_id),
	             EXISTS (SELECT 1 FROM employee_accounts b JOIN accounts a ON a.id = b.account_id WHERE a.email = i.email AND b.company_id = i.company_id),
	             EXISTS (SELECT 1 FROM employee_accounts b JOIN accounts a ON a.id = b.account_id WHERE a.email = i.email),
	             coalesce((SELECT k.name FROM sso_connections k WHERE k.company_id = i.company_id), ''),
	             EXISTS (SELECT 1 FROM sso_connections k JOIN sso_domains d ON d.connection_id = k.id
	                     WHERE k.company_id = i.company_id AND d.domain = substring(i.email FROM '@([^@]*)$') AND d.approved_at IS NOT NULL),
	             c.sso_required
	      FROM employee_invitations i JOIN employees e ON e.id = i.employee_id AND e.company_id = i.company_id
	        JOIN companies c ON c.id = i.company_id
	      WHERE i.token_hash = $1 AND i.expires_at > $2 AND lower(trim(e.email)) = i.email AND e.left_on IS NULL AND c.closed_at IS NULL`
	if lock {
		q += ` FOR UPDATE OF i`
	}
	var anyBound bool
	err := tx.QueryRow(ctx, q, invitationHash(token), now).Scan(&i.CompanyID, &i.Company, &i.EmployeeID, &i.Email, &i.Expires, &i.Name,
		&i.Account, &i.SSO, &i.Bound, &anyBound, &i.SSOName, &i.SSODomain, &i.SSORequired)
	if errors.Is(err, pgx.ErrNoRows) {
		return i, ErrNoInvitation
	}
	i.Unbound = i.Account == "passkey" && !anyBound
	i.HasAccount = i.Account == "panel" || i.Account == "passkey"
	return i, err
}

// lockInvitation locks the employee of an invitation, then the invitation (as an invitation made and an employee
// removed lock them), and reads it.
func lockInvitation(ctx context.Context, tx pgx.Tx, token string, now time.Time) (Invitation, error) {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM employees e JOIN employee_invitations i ON i.employee_id = e.id WHERE i.token_hash = $1 FOR UPDATE OF e`,
		invitationHash(token)); err != nil {
		return Invitation{}, err
	}
	return invitation(ctx, tx, token, now, true)
}

// InvitationOf is the invitation of a link's token, to show on its page: ErrNoInvitation for one not good.
func InvitationOf(ctx context.Context, s *store.Store, token string, now time.Time) (Invitation, error) {
	var i Invitation
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		i, err = invitation(ctx, tx, token, now, false)
		return err
	})
	return i, err
}

// TakeInvitation binds the invitation's employee to the account signed in (o, its sign-in), of the e-mail it went
// to, in place of an account bound to them before, and uses the invitation up: the company's id. The company's audit
// log's employee.bind names the employee, the account and the one it replaced. ErrSSORequired when the sign-in, the
// account bound, wouldn't open the company (one requiring SSO): nothing changed.
func TakeInvitation(ctx context.Context, s *store.Store, token string, o auth.Opener, now time.Time) (Invitation, error) {
	accountID := o.AccountID
	var i Invitation
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		if i, err = lockInvitation(ctx, tx, token, now); err != nil {
			return err
		}
		var email string
		// Shared: RemoveUnbound, judging it, waits for the binding (or this waits for its removal)
		if err := tx.QueryRow(ctx, `SELECT email FROM accounts WHERE id = $1 AND NOT disabled FOR SHARE`, accountID).Scan(&email); errors.Is(err, pgx.ErrNoRows) {
			return ErrOtherAccount
		} else if err != nil {
			return err
		}
		if email != i.Email {
			return ErrOtherAccount
		}
		var other bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM employee_accounts WHERE company_id = $1 AND account_id = $2 AND employee_id <> $3)`,
			i.CompanyID, accountID, i.EmployeeID).Scan(&other); err != nil {
			return err
		}
		if other {
			return ErrBoundOther
		}
		var replaced string
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT account_id::text FROM employee_accounts WHERE employee_id = $1 AND account_id <> $2), '')`,
			i.EmployeeID, accountID).Scan(&replaced); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO employee_accounts (employee_id, company_id, account_id, bound_at) VALUES ($1, $2, $3, $4)
		                           ON CONFLICT (employee_id) DO UPDATE SET account_id = EXCLUDED.account_id, bound_at = EXCLUDED.bound_at`,
			i.EmployeeID, i.CompanyID, accountID, now); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23505" { // another employee's invitation taken by it at once
				return ErrBoundOther
			}
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM employee_invitations WHERE employee_id = $1`, i.EmployeeID); err != nil {
			return err
		}
		d := map[string]any{"employee": i.EmployeeID}
		if replaced != "" {
			d["replaced"] = replaced
		}
		if _, err := audit.Append(ctx, tx, audit.CompanyChain(i.CompanyID), i.CompanyID, "account:"+accountID, "employee.bind", d); err != nil {
			return err
		}
		// Bound, the sign-in opens the company (one requiring SSO: through a connection covering it), else nothing is
		// (v1.5, part 44d-3): an employee's page that would never open isn't made
		if ok, _, err := auth.OpensTx(ctx, tx, o, i.CompanyID); err != nil {
			return err
		} else if !ok {
			return ErrSSORequired
		}
		return nil
	})
	return i, err
}

// BoundEmployee is the employee an account is bound to in a company: their id (32 hex, as the statistics have it),
// their name and the company's; ErrNotFound for none, or one who left.
func BoundEmployee(ctx context.Context, s *store.Store, accountID, companyID string) (id, name, company string, err error) {
	if !isUUID(companyID) || !isUUID(accountID) {
		return "", "", "", ErrNotFound
	}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT replace(e.id::text, '-', ''), e.name, c.name FROM employee_accounts b
		                         JOIN employees e ON e.id = b.employee_id AND e.company_id = b.company_id
		                         JOIN companies c ON c.id = b.company_id
		                         WHERE b.company_id = $1 AND b.account_id = $2 AND e.left_on IS NULL AND c.closed_at IS NULL`, companyID, accountID).Scan(&id, &name, &company)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return id, name, company, err
}

// Bound is a company an account sees its own statistics in: the company's id and name.
type Bound struct{ CompanyID, Company string }

// BoundCompanies are the companies an account sees its own statistics in, by name.
func BoundCompanies(ctx context.Context, s *store.Store, accountID string) ([]Bound, error) {
	var out []Bound
	if !isUUID(accountID) {
		return nil, nil
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.id::text, c.name FROM employee_accounts b JOIN employees e ON e.id = b.employee_id AND e.company_id = b.company_id
		                            JOIN companies c ON c.id = b.company_id
		                            WHERE b.account_id = $1 AND e.left_on IS NULL AND c.closed_at IS NULL ORDER BY c.name, c.id`, accountID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Bound, error) {
			var b Bound
			return b, r.Scan(&b.CompanyID, &b.Company)
		})
		return err
	})
	return out, err
}

// AccessOf is how an employee's own statistics stand, for an administrator's page of them.
func AccessOf(ctx context.Context, s *store.Store, accountID, companyID, employeeID string, now time.Time) (Access, error) {
	var a Access
	if !isUUID(employeeID) {
		return a, ErrNotFound
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := (Actor{Account: accountID}).check(ctx, tx, companyID, true); err != nil {
			return err
		}
		var bound, invited *time.Time
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT a.email FROM employee_accounts b JOIN accounts a ON a.id = b.account_id
		                                              WHERE b.employee_id = $1 AND b.company_id = $2), ''),
		                                   (SELECT bound_at FROM employee_accounts WHERE employee_id = $1 AND company_id = $2),
		                                   (SELECT expires_at FROM employee_invitations WHERE employee_id = $1 AND company_id = $2 AND expires_at > $3)`,
			employeeID, companyID, now).Scan(&a.Account, &bound, &invited); err != nil {
			return err
		}
		if bound != nil {
			a.Bound = *bound
		}
		if invited != nil {
			a.Invited = *invited
		}
		return nil
	})
	return a, err
}
