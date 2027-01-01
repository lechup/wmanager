package records

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/store"
)

// An employee's account of a passkey alone (v1.5, part 44d-2; decided 2026-12-31): an invitation whose e-mail has
// no account here, in a company with no SSO connection of its own, makes one at its page, its passkey made there
// signing it in alone; an invitation whose e-mail has one, its passkey made there replaces the account's passkeys (a
// lost one), when the account is bound in the invitation's company already (decided 2027-01-01: another company's
// administrator, holding its link, unbinds no one), ends its sessions and removes its bindings to other employees (of
// other companies too: whoever holds the link sees no other company's statistics of the person's). The account is never a member (migration 00084); left
// with no binding, RemoveUnbound removes it.

var (
	// ErrHasAccount is an invitation whose e-mail has an account signing in with its password: it signs in and takes
	// it (TakeInvitation).
	ErrHasAccount = errors.New("records: the e-mail has an account: sign in and accept the invitation")
	// ErrAccountDisabled is an invitation whose e-mail's account is disabled by the server's owner.
	ErrAccountDisabled = errors.New("records: the e-mail's account is disabled")
	// ErrSSOCompany is an invitation of a company with an SSO connection of its own: bound by it, no passkey alone.
	ErrSSOCompany = errors.New("records: the company's employees are bound by its SSO connection")
	// ErrNotBound is an invitation whose e-mail's account of a passkey alone isn't bound in its company: it signs in
	// with its passkey and accepts; a lost one is replaced by an invitation of a company it is bound in.
	ErrNotBound = errors.New("records: the e-mail's account isn't bound in the company: sign in with its passkey")
	// ErrAccountChanged is a page shown for a new account when the e-mail has one now (or for its account when it is
	// gone, or another): opened again, it says what its passkey does.
	ErrAccountChanged = errors.New("records: the e-mail's account has changed since the page was shown")
)

// RemoveUnbound removes the employees' accounts of a passkey alone left with no binding (the employee left or
// removed, the company deleted, the employee bound to another account), each in the server's audit log
// (account.remove, with its e-mail: the server's log is the owner's): how many. The server's retention runs it each
// hour. Each account is locked, then judged by a statement of its own, so a binding committed meanwhile keeps it.
func RemoveUnbound(ctx context.Context, s *store.Store) (int, error) {
	var ids []string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.id::text FROM accounts a
		                            WHERE a.passkey_only AND NOT EXISTS (SELECT 1 FROM employee_accounts b WHERE b.account_id = a.id)
		                            ORDER BY a.id LIMIT 1000`)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			var email string
			if err := tx.QueryRow(ctx, `SELECT email FROM accounts WHERE id = $1 AND passkey_only FOR UPDATE`, id).Scan(&email); errors.Is(err, pgx.ErrNoRows) {
				return nil
			} else if err != nil {
				return err
			}
			removed, err := removeIfUnbound(ctx, tx, id, email)
			if removed {
				n++
			}
			return err
		})
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// removeIfUnbound removes an account of a passkey alone, locked by the caller, when it is bound in no company (judged
// by a statement of its own, so a binding committed before the lock keeps it), in the server's audit log.
func removeIfUnbound(ctx context.Context, tx pgx.Tx, id, email string) (bool, error) {
	var bound bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM employee_accounts WHERE account_id = $1)`, id).Scan(&bound); err != nil || bound {
		return false, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM accounts WHERE id = $1`, id); err != nil {
		return false, err
	}
	_, err := audit.Append(ctx, tx, audit.ServerChain, "", "system", "account.remove",
		map[string]any{"account": id, "email": email, "passkey_only": true, "why": "no employee bound"})
	return err == nil, err
}

// passkeyAccount is the account of a passkey alone an invitation's passkey is for: its id ("" to make one), as the
// invitation stands now, locked. One bound in no company is removed here, a new one made in its place.
func passkeyAccount(ctx context.Context, tx pgx.Tx, i Invitation) (string, error) {
	if i.SSO {
		return "", ErrSSOCompany
	}
	if i.SSORequired { // a passkey alone opens no company requiring SSO
		return "", ErrSSORequired
	}
	var id string
	var alone, disabled bool
	err := tx.QueryRow(ctx, `SELECT id::text, passkey_only, disabled FROM accounts WHERE email = $1 FOR UPDATE`, i.Email).Scan(&id, &alone, &disabled)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "", nil
	case err != nil:
		return "", err
	case disabled:
		return "", ErrAccountDisabled
	case !alone:
		return "", ErrHasAccount
	}
	var bound bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM employee_accounts WHERE account_id = $1 AND company_id = $2)`, id, i.CompanyID).Scan(&bound); err != nil {
		return "", err
	}
	if bound {
		return id, nil
	}
	if removed, err := removeIfUnbound(ctx, tx, id, i.Email); err != nil || removed {
		return "", err
	}
	return "", ErrNotBound
}

// BeginPasskeyInvitation starts making the passkey alone at an invitation's page, the page shown for a new account
// (replace false) or for the e-mail's account of a passkey alone (true): the options of navigator.credentials.create,
// the ceremony kept with the invitation (a later one replacing it). ErrAccountChanged when the e-mail's account isn't
// the page's any more.
func BeginPasskeyInvitation(ctx context.Context, s *store.Store, a *auth.Service, rp auth.RP, token string, replace bool, now time.Time) ([]byte, error) {
	var out []byte
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		i, err := lockInvitation(ctx, tx, token, now)
		if err != nil {
			return err
		}
		id, err := passkeyAccount(ctx, tx, i)
		if err != nil {
			return err
		}
		if (id != "") != replace {
			return ErrAccountChanged
		}
		if id == "" {
			id = uuid.NewString()
		}
		name := i.Name
		if name == "" {
			name = i.Email
		}
		var ceremony []byte
		if out, ceremony, err = a.PasskeyAloneOptions(rp, id, i.Email, name); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE employee_invitations SET webauthn = $2, webauthn_new = $3 WHERE employee_id = $1`, i.EmployeeID, ceremony, !replace)
		return err
	})
	return out, err
}

// TakePasskeyInvitation checks the browser's answer to BeginPasskeyInvitation's ceremony and keeps the passkey (its
// name given): a new account's of a passkey alone, or in place of the account's passkeys; the employee bound to it,
// the invitation used. It returns the invitation and the token of the account's full session. The ceremony is used up
// whether the answer is accepted or not (auth.ErrPasskey, auth.ErrNoCeremony).
func TakePasskeyInvitation(ctx context.Context, s *store.Store, a *auth.Service, rp auth.RP, token, name string, response []byte,
	now time.Time) (Invitation, string, error) {
	var i Invitation
	if err := auth.CheckPasskeyName(name); err != nil {
		return i, "", err
	}
	var session string
	var answer error
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		if i, err = lockInvitation(ctx, tx, token, now); err != nil {
			return err
		}
		var ceremony []byte
		var forNew *bool
		if err := tx.QueryRow(ctx, `SELECT webauthn, webauthn_new FROM employee_invitations WHERE employee_id = $1`, i.EmployeeID).Scan(&ceremony, &forNew); err != nil {
			return err
		}
		if ceremony == nil || forNew == nil {
			answer = auth.ErrNoCeremony
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE employee_invitations SET webauthn = NULL, webauthn_new = NULL WHERE employee_id = $1`, i.EmployeeID); err != nil {
			return err
		}
		existing, err := passkeyAccount(ctx, tx, i)
		if err != nil {
			return err
		}
		label := i.Name
		if label == "" {
			label = i.Email
		}
		id, k, err := a.PasskeyAloneCredential(rp, ceremony, i.Email, label, response)
		if errors.Is(err, auth.ErrPasskey) || errors.Is(err, auth.ErrNoCeremony) {
			answer = err
			return nil // commit: the ceremony is used up
		}
		if err != nil {
			return err
		}
		// The page's account the e-mail's still: not one made since a page for a new one, nor another (or none) since a
		// page for its own (an id of an account removed is never taken again)
		if (*forNew && existing != "") || (!*forNew && id != existing) {
			answer = ErrAccountChanged
			return nil
		}
		d := map[string]any{"employee": i.EmployeeID, "passkey": "new"}
		if existing == "" {
			if _, err := tx.Exec(ctx, `INSERT INTO accounts (id, email, name, passkey_only) VALUES ($1, $2, $3, true)`, id, i.Email, i.Name); err != nil {
				var pe *pgconn.PgError
				if errors.As(err, &pe) && pe.Code == "23505" { // an account of the e-mail made meanwhile
					return ErrHasAccount
				}
				return err
			}
			if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+id, "account.create",
				map[string]any{"account": id, "email": i.Email, "passkey_only": true}); err != nil {
				return err
			}
			if err := auth.AddPasskey(ctx, tx, id, rp.ID, name, k); err != nil {
				return err
			}
		} else {
			d["passkey"] = "replaced"
			removed, err := auth.ReplacePasskeys(ctx, tx, id, rp.ID, name, k)
			if err != nil {
				return err
			}
			if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "account:"+id, "passkey.replace",
				map[string]any{"email": i.Email, "removed": removed}); err != nil {
				return err
			}
			// Its bindings to other employees go, each company's log saying so (not by which invitation)
			rows, err := tx.Query(ctx, `DELETE FROM employee_accounts WHERE account_id = $1 AND employee_id <> $2
			                            RETURNING company_id::text, employee_id::text`, id, i.EmployeeID)
			if err != nil {
				return err
			}
			type gone struct{ company, employee string }
			left, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (gone, error) {
				var g gone
				return g, r.Scan(&g.company, &g.employee)
			})
			if err != nil {
				return err
			}
			for _, g := range left {
				if _, err := audit.Append(ctx, tx, audit.CompanyChain(g.company), g.company, "account:"+id, "employee.unbind",
					map[string]any{"employee": g.employee, "why": "passkeys replaced"}); err != nil {
					return err
				}
			}
		}
		var replaced string
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT account_id::text FROM employee_accounts WHERE employee_id = $1 AND account_id <> $2), '')`,
			i.EmployeeID, id).Scan(&replaced); err != nil {
			return err
		}
		if replaced != "" {
			d["replaced"] = replaced
		}
		if _, err := tx.Exec(ctx, `INSERT INTO employee_accounts (employee_id, company_id, account_id, bound_at) VALUES ($1, $2, $3, $4)
		                           ON CONFLICT (employee_id) DO UPDATE SET account_id = EXCLUDED.account_id, bound_at = EXCLUDED.bound_at`,
			i.EmployeeID, i.CompanyID, id, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM employee_invitations WHERE employee_id = $1`, i.EmployeeID); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.CompanyChain(i.CompanyID), i.CompanyID, "account:"+id, "employee.bind", d); err != nil {
			return err
		}
		session, err = a.StartFull(ctx, tx, id, i.Email)
		return err
	})
	if err != nil {
		return i, "", err
	}
	if answer != nil {
		return i, "", answer
	}
	return i, session, nil
}
