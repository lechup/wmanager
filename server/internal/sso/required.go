package sso

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/notices"
	"github.com/lechup/wmanager/server/internal/store"
)

// SSO required (v1.3, requirement 20a; docs/v1.3.md "20 SSO for the panel"): a company's administrators require SSO
// of its members (auth.OpensTx), naming at most two accounts of the company's that still sign in with a password and
// a passkey, for a provider that is down.

// MaxBreakglass is how many accounts sign in with a password and a passkey in a company that requires SSO.
const MaxBreakglass = 2

// Errors of SSO required.
var (
	ErrBreakglassMany = errors.New("sso: at most two accounts for a provider that is down")
	// ErrBreakglassAccount: one of the accounts isn't a member of the company with a password
	ErrBreakglassAccount = errors.New("sso: an account for a provider that is down is a member with a password")
	// ErrNotCovered: no connection signs the company in (its own or the owner's naming it, with a domain approved)
	ErrNotCovered = errors.New("sso: no connection signs this company in")
	// ErrLockout: the session setting it wouldn't open the company after
	ErrLockout = errors.New("sso: requiring SSO would lock this sign-in out")
	// ErrRequired: the company's connection is the one that covers it while it requires SSO
	ErrRequired = errors.New("sso: the company requires SSO through this connection")
)

// Required is a company's SSO required, as its page of SSO shows it.
type Required struct {
	On      bool
	Covered bool // a connection signs the company in
	// Breakglass are the accounts for a provider that is down; Candidates the members with a password, who may be
	Breakglass []string
	Candidates []Candidate
}

// Candidate is a member of the company with a password: whether it has a passkey (which it signs in with when the
// company requires SSO).
type Candidate struct {
	ID, Email string
	Passkey   bool
}

// coveredOf says whether a connection signs a company (its id's text, as SQL) in: its own, or the owner's whose rules
// name it, with a domain approved.
func coveredOf(id string) string {
	return `EXISTS (SELECT 1 FROM sso_connections k JOIN sso_domains d ON d.connection_id = k.id AND d.approved_at IS NOT NULL
	WHERE k.company_id::text = ` + id + `
	   OR (k.company_id IS NULL AND k.mapping @> jsonb_build_array(jsonb_build_object('company', ` + id + `))))`
}

var coveredSQL = coveredOf("$1::text")

// A company that requires SSO keeps a connection that signs it in: what could take its last one (a connection
// removed, its issuer changed, a domain removed or refused, the owner's rules) takes coverageLock first, as setting SSO
// required does, so two of them side by side don't each see the other's connection; then each newly uncovered
// company refuses a company's change (ErrRequired), and is noted for an owner's (keepCovered).
func coverageLock(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('wmanager: the SSO coverage'))`)
	return err
}

// uncovered are the companies that require SSO no connection signs in.
func uncovered(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT c.id::text FROM companies c WHERE c.sso_required AND NOT `+coveredOf("c.id::text")+` ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// keepCovered checks, after a change, that no company requiring SSO was left without a connection by it (before:
// uncovered before it): a company's change is refused; the owner's (their connection, a domain refused) goes, each
// company it left uncovered told (its audit log, sso.uncovered, and a notice to its administrators: only the owner and
// its accounts for a provider that is down open it now).
func keepCovered(ctx context.Context, tx pgx.Tx, before []string, owner bool, accountID string, now time.Time) error {
	after, err := uncovered(ctx, tx)
	if err != nil {
		return err
	}
	for _, c := range after {
		if slices.Contains(before, c) {
			continue
		}
		if !owner {
			return ErrRequired
		}
		if err := appendAudit(ctx, tx, accountID, c, "sso.uncovered", nil); err != nil {
			return err
		}
		if err := notices.Add(ctx, tx, c, "uncovered", nil, now); err != nil {
			return err
		}
	}
	return nil
}

// GetRequired is a company's SSO required, for one of its administrators.
func GetRequired(ctx context.Context, s *store.Store, accountID, companyID string) (Required, error) {
	var out Required
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT sso_required, `+coveredSQL+`, ARRAY(SELECT account_id::text FROM sso_breakglass
		                                   WHERE company_id = c.id ORDER BY account_id)
		                           FROM companies c WHERE c.id::text = $1`, companyID).Scan(&out.On, &out.Covered, &out.Breakglass); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.id, a.email, EXISTS (SELECT 1 FROM passkeys p WHERE p.account_id = a.id)
		                            FROM memberships m JOIN accounts a ON a.id = m.account_id
		                            WHERE m.company_id::text = $1 AND NOT a.sso AND NOT a.disabled ORDER BY a.email`, companyID)
		if err != nil {
			return err
		}
		out.Candidates, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Candidate, error) {
			var c Candidate
			return c, r.Scan(&c.ID, &c.Email, &c.Passkey)
		})
		return err
	})
	return out, err
}

// SetRequired sets whether a company requires SSO, and its accounts for a provider that is down, for one of its
// administrators: required only when a connection signs the company in, and not when the session setting it would
// open the company no more (by). In the company's audit log (sso.required) and e-mailed to its administrators.
func SetRequired(ctx context.Context, s *store.Store, by auth.Opener, companyID string, on bool, breakglass []string, now time.Time) error {
	slices.Sort(breakglass)
	breakglass = slices.Compact(breakglass)
	if len(breakglass) > MaxBreakglass {
		return ErrBreakglassMany
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := may(ctx, tx, by.AccountID, companyID); err != nil {
			return err
		}
		// The lock first, then each read a statement of its own: it sees what a change before it committed
		if err := coverageLock(ctx, tx); err != nil {
			return err
		}
		var was, covered bool
		var before []string
		if err := tx.QueryRow(ctx, `SELECT sso_required, `+coveredSQL+`, ARRAY(SELECT account_id::text FROM sso_breakglass
		                                   WHERE company_id = c.id ORDER BY account_id)
		                           FROM companies c WHERE c.id::text = $1`, companyID).Scan(&was, &covered, &before); err != nil {
			return err
		}
		if on && !covered {
			return ErrNotCovered
		}
		var emails []string
		for _, id := range breakglass {
			var email string
			err := tx.QueryRow(ctx, `SELECT a.email FROM memberships m JOIN accounts a ON a.id = m.account_id
			                         WHERE m.company_id::text = $1 AND a.id::text = $2 AND NOT a.sso AND NOT a.disabled`, companyID, id).Scan(&email)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrBreakglassAccount
			} else if err != nil {
				return err
			}
			emails = append(emails, email)
		}
		slices.Sort(emails)
		if was == on && slices.Equal(before, breakglass) {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE companies SET sso_required = $2 WHERE id::text = $1`, companyID, on); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sso_breakglass WHERE company_id::text = $1`, companyID); err != nil {
			return err
		}
		for _, id := range breakglass {
			if _, err := tx.Exec(ctx, `INSERT INTO sso_breakglass (company_id, account_id, set_at, set_by) VALUES ($1, $2, $3, $4)`,
				companyID, id, now, by.AccountID); err != nil {
				return err
			}
		}
		if on {
			ok, _, err := auth.OpensTx(ctx, tx, by, companyID)
			if err != nil {
				return err
			}
			if !ok {
				return ErrLockout
			}
		}
		if err := appendAudit(ctx, tx, by.AccountID, companyID, "sso.required", map[string]any{"required": on, "accounts": emails}); err != nil {
			return err
		}
		state := "off"
		if on {
			state = "on"
		}
		return notices.Add(ctx, tx, companyID, "required."+state, map[string]string{"accounts": strings.Join(emails, ", ")}, now)
	})
}

// Link is a connection that signs a company in, as its sign-in link (/signin/sso/<id>) shows it.
type Link struct {
	ID, Name string
}

// Covering are the connections that sign a company in (its own, the owner's naming it), for the page that tells a
// member the company requires SSO.
func Covering(ctx context.Context, s *store.Store, companyID string) ([]Link, error) {
	var out []Link
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT k.id, k.name FROM sso_connections k
		                            WHERE (k.company_id::text = $1
		                                   OR (k.company_id IS NULL AND k.mapping @> jsonb_build_array(jsonb_build_object('company', $1::text))))
		                              AND EXISTS (SELECT 1 FROM sso_domains d WHERE d.connection_id = k.id AND d.approved_at IS NOT NULL)
		                            ORDER BY k.company_id NULLS LAST, k.name`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Link, error) {
			var l Link
			return l, r.Scan(&l.ID, &l.Name)
		})
		return err
	})
	return out, err
}
