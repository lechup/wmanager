// Package retention is how long a company keeps its logs and output (v1.3, requirement 26a; docs/v1.3.md "26
// Retention of logs and output"): each kind of data has a period the company's administrators choose within the least
// and most the owner of the server sets (decided 2026-12-09). The defaults are the fixed periods of before, and the job
// and action runs get one, a year. The server deletes what is older each day, for each company (Keeper), and asks the
// kit's Loki to delete the company's lines older than its period; the billing's counts go after the owner's years.
package retention

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// Kind is a kind of data kept for a period.
type Kind string

// The kinds.
const (
	Runs         Kind = "runs"          // the job and action runs, with their output and files
	Loki         Kind = "loki"          // the computers' logs in the kit's Loki
	Events       Kind = "events"        // the security events, their drops and gaps
	Inventory    Kind = "inventory"     // the inventory's history (its changes)
	Alerts       Kind = "alerts"        // the alerts once ended
	Addresses    Kind = "addresses"     // a lost computer's addresses after its found
	Reports      Kind = "reports"       // the monthly compliance reports
	Diagnostics  Kind = "diagnostics"   // the diagnostics bundles (the files of the actions' runs)
	Leavers      Kind = "leavers"       // the employees who left, after leaving, once no account of theirs is made
	Devices      Kind = "devices"       // a network's devices after last seen, and its random addresses' daily counts (v1.4)
	Checks       Kind = "checks"        // the checks of a network's watched devices (v1.4)
	ActivitySums Kind = "activity_sums" // a unit's and a site's sums kept past the people's days (v1.5, part 44c-4b-2)
)

// Rule is a kind's default period and the owner's least and most by default, in days (Loki's default and most: the
// kit's retention).
type Rule struct {
	Kind                 Kind
	Default, Least, Most int
}

// Kinds are the kinds in the order the pages show them (docs/v1.3.md, the table of 26).
var Kinds = []Rule{
	{Runs, 365, 30, 1825},
	{Loki, 0, 7, 0},
	{Events, 365, 90, 1825},
	{Inventory, 730, 90, 1825},
	{Alerts, 90, 30, 730},
	{Addresses, 90, 30, 365},
	{Reports, 730, 365, 3650},
	{Diagnostics, 14, 1, 30},
	{Leavers, 365, 30, 3650},
	{Devices, 90, 30, 730},
	{Checks, 30, 7, 365},
	{ActivitySums, 730, 90, 1825},
}

// The bounds.
const (
	MaxDays      = 36600 // a period's most: a hundred years
	BillingYears = 5     // how long the billing's counts are kept by default (for invoices)
	MaxBilling   = 100
	Day          = 24 * time.Hour
)

// Errors.
var (
	// ErrNotAdmin is an account that isn't one of the company's administrators.
	ErrNotAdmin = chains.ErrNotAdmin
	// ErrNotOwner is an account that isn't the owner of the server.
	ErrNotOwner = errors.New("retention: only the owner of the server")
)

// BadError is a period or a limit out of its bounds: its kind ("billing": the billing's years).
type BadError struct{ Kind Kind }

func (e *BadError) Error() string { return fmt.Sprintf("retention: %s out of its bounds", e.Kind) }

// Billing is the BadError kind of the billing's years.
const Billing Kind = "billing"

// ServerAudit is the BadError kind of the server's audit log's period.
const ServerAudit Kind = "server_audit"

// kinds are the kinds that apply: Loki's only with the kit's Loki (lokiKeep: its retention in days, 0 for none).
func kinds(lokiKeep int) []Rule {
	var out []Rule
	for _, r := range Kinds {
		if r.Kind == Loki {
			if lokiKeep <= 0 {
				continue
			}
			r.Default, r.Most, r.Least = lokiKeep, lokiKeep, min(r.Least, lokiKeep)
		}
		out = append(out, r)
	}
	return out
}

// KindsOf are the kinds that apply, with the kit's retention for Loki's (lokiKeep, in days; 0: no kit's Loki, no
// Loki's period).
func KindsOf(lokiKeep int) []Rule { return kinds(lokiKeep) }

// Limit is the owner's least and most of a kind, in days.
type Limit struct{ Least, Most int }

// Limits are the owner of the server's: each kind's least and most, the years the billing's counts are kept, and the
// server's own audit log's period in days (0: kept whole; v1.3, requirement 26b).
type Limits struct {
	Of           map[Kind]Limit
	BillingYears int
	AuditDays    int
}

// readLimits reads the owner's limits: the defaults where the owner set none, Loki's most never past the kit's.
func readLimits(ctx context.Context, tx pgx.Tx, lokiKeep int) (Limits, error) {
	l := Limits{Of: map[Kind]Limit{}, BillingYears: BillingYears}
	for _, r := range kinds(lokiKeep) {
		l.Of[r.Kind] = Limit{r.Least, r.Most}
	}
	rows, err := tx.Query(ctx, `SELECT kind, least_days, most_days FROM retention_limits`)
	if err != nil {
		return l, err
	}
	defer rows.Close()
	for rows.Next() {
		var k Kind
		var lim Limit
		if err := rows.Scan(&k, &lim.Least, &lim.Most); err != nil {
			return l, err
		}
		if _, ok := l.Of[k]; !ok {
			continue
		}
		if k == Loki {
			lim.Most = min(lim.Most, lokiKeep)
			lim.Least = min(lim.Least, lim.Most)
		}
		l.Of[k] = lim
	}
	if err := rows.Err(); err != nil {
		return l, err
	}
	err = tx.QueryRow(ctx, `SELECT billing_years, coalesce(audit_days, 0) FROM retention_owner`).
		Scan(&l.BillingYears, &l.AuditDays)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return l, err
}

// Period is a company's period of a kind, in days: what is kept (the chosen one or the default, within the owner's
// limits), what its administrators chose (0: the default), the default, and the owner's limits.
type Period struct {
	Kind                  Kind
	Days, Chosen, Default int
	Limit
}

// periods are the company's periods of the kinds that apply.
func periods(ctx context.Context, tx pgx.Tx, companyID string, lim Limits, lokiKeep int) ([]Period, error) {
	rows, err := tx.Query(ctx, `SELECT kind, days FROM retention_periods WHERE company_id = $1`, companyID)
	if err != nil {
		return nil, err
	}
	chosen := map[Kind]int{}
	defer rows.Close()
	for rows.Next() {
		var k Kind
		var d int
		if err := rows.Scan(&k, &d); err != nil {
			return nil, err
		}
		chosen[k] = d
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []Period
	for _, r := range kinds(lokiKeep) {
		p := Period{Kind: r.Kind, Chosen: chosen[r.Kind], Default: r.Default, Limit: lim.Of[r.Kind]}
		p.Days = p.Default
		if p.Chosen > 0 {
			p.Days = p.Chosen
		}
		p.Days = max(p.Least, min(p.Days, p.Most))
		out = append(out, p)
	}
	return out, nil
}

// Days is the company's period of a kind (not Loki's, which needs the kit's retention), in the transaction of what
// uses it.
func Days(ctx context.Context, tx pgx.Tx, companyID string, k Kind) (int, error) {
	if k == Loki {
		return 0, errors.New("retention: Loki's period needs the kit's retention")
	}
	lim, err := readLimits(ctx, tx, 0)
	if err != nil {
		return 0, err
	}
	ps, err := periods(ctx, tx, companyID, lim, 0)
	if err != nil {
		return 0, err
	}
	for _, p := range ps {
		if p.Kind == k {
			return p.Days, nil
		}
	}
	return 0, fmt.Errorf("retention: no kind %q", k)
}

// Cut is the time before which a period of days deletes.
func Cut(now time.Time, days int) time.Time { return now.Add(-time.Duration(days) * Day) }

// owner checks, in the server's own work, that the account is the owner of the server's.
func owner(ctx context.Context, tx pgx.Tx, accountID string) error {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT is_owner AND NOT disabled FROM accounts WHERE id = $1`, accountID).Scan(&ok); err != nil &&
		!errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !ok {
		return ErrNotOwner
	}
	return nil
}

// OwnerLimits are the owner's limits, for the owner of the server.
func OwnerLimits(ctx context.Context, s *store.Store, accountID string, lokiKeep int) (Limits, error) {
	var l Limits
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := owner(ctx, tx, accountID); err != nil {
			return err
		}
		var err error
		l, err = readLimits(ctx, tx, lokiKeep)
		return err
	})
	return l, err
}

// Check checks the owner's limits: each kind's least and most within 1 and MaxDays (Loki's most at most the kit's
// retention), the billing's years 1 to MaxBilling, the server's audit log's days 0 (whole) or 730 to MaxDays.
func (l Limits) Check(lokiKeep int) error {
	for _, r := range kinds(lokiKeep) {
		v, ok := l.Of[r.Kind]
		if !ok || v.Least < 1 || v.Most < v.Least || v.Most > MaxDays || (r.Kind == Loki && v.Most > lokiKeep) {
			return &BadError{r.Kind}
		}
	}
	if l.BillingYears < 1 || l.BillingYears > MaxBilling {
		return &BadError{Billing}
	}
	if l.AuditDays != 0 && (l.AuditDays < verify.MinAuditKeep || l.AuditDays > MaxDays) {
		return &BadError{ServerAudit}
	}
	return nil
}

// SetLimits sets the owner's limits (Check): a kind's left at its defaults is kept as none, so Loki's follow the kit's
// retention. The change goes in the server's audit log.
func SetLimits(ctx context.Context, s *store.Store, accountID string, l Limits, lokiKeep int, now time.Time) error {
	if err := l.Check(lokiKeep); err != nil {
		return err
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := owner(ctx, tx, accountID); err != nil {
			return err
		}
		old, err := readLimits(ctx, tx, lokiKeep)
		if err != nil {
			return err
		}
		changed := map[string]any{}
		for _, r := range kinds(lokiKeep) {
			v := l.Of[r.Kind]
			if v == old.Of[r.Kind] {
				continue
			}
			changed[string(r.Kind)] = map[string]int{"least": v.Least, "most": v.Most}
			if v == (Limit{r.Least, r.Most}) {
				_, err = tx.Exec(ctx, `DELETE FROM retention_limits WHERE kind = $1`, r.Kind)
			} else {
				_, err = tx.Exec(ctx, `INSERT INTO retention_limits (kind, least_days, most_days, set_at, set_by) VALUES ($1, $2, $3, $4, $5)
				                       ON CONFLICT (kind) DO UPDATE SET least_days = $2, most_days = $3, set_at = $4, set_by = $5`,
					r.Kind, v.Least, v.Most, now, accountID)
			}
			if err != nil {
				return err
			}
		}
		if l.BillingYears != old.BillingYears {
			changed["billing_years"] = l.BillingYears
		}
		if l.AuditDays != old.AuditDays {
			changed["audit_days"] = l.AuditDays
		}
		if l.BillingYears != old.BillingYears || l.AuditDays != old.AuditDays {
			if l.BillingYears == BillingYears && l.AuditDays == 0 {
				_, err = tx.Exec(ctx, `DELETE FROM retention_owner`)
			} else {
				_, err = tx.Exec(ctx, `INSERT INTO retention_owner (billing_years, audit_days, set_at, set_by)
				                       VALUES ($1, nullif($2, 0), $3, $4)
				                       ON CONFLICT (only_row) DO UPDATE
				                       SET billing_years = $1, audit_days = nullif($2, 0), set_at = $3, set_by = $4`,
					l.BillingYears, l.AuditDays, now, accountID)
			}
			if err != nil {
				return err
			}
		}
		if len(changed) == 0 {
			return nil
		}
		_, err = audit.Append(ctx, tx, audit.ServerChain, "", "account:"+accountID, "retention.limits", changed)
		return err
	})
}

// Settings are a company's retention as its administrators see it.
type Settings struct {
	Periods      []Period
	OwnLoki      bool // its computers' logs go to its own Loki, which keeps them as its own settings say
	BillingYears int
	AuditKeep    int           // its audit log's period in days, from its newest signed state (0: kept whole)
	AuditAnchor  *audit.Anchor // the last entry cut off its audit log, nil when none
	RanAt        *time.Time    // the server's last deleting
	LokiAt       *time.Time    // its last request to the kit's Loki
	LokiError    string        // what Loki answered it, when not a yes
}

// admin checks that the account is one of the company's administrators.
func admin(ctx context.Context, tx pgx.Tx, accountID, companyID string) error {
	r, err := chains.Role(ctx, tx, accountID, companyID)
	if err != nil {
		return err
	}
	if r != "admin" {
		return ErrNotAdmin
	}
	return nil
}

// Company is the company's retention, for one of its administrators (read as the account: the tables' row-level
// security too).
func Company(ctx context.Context, s *store.Store, accountID, companyID string, lokiKeep int) (Settings, error) {
	var out Settings
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		lim, err := readLimits(ctx, tx, lokiKeep)
		if err != nil {
			return err
		}
		if out.Periods, err = periods(ctx, tx, companyID, lim, lokiKeep); err != nil {
			return err
		}
		out.BillingYears = lim.BillingYears
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM company_loki WHERE company_id = $1)`, companyID).Scan(&out.OwnLoki); err != nil {
			return err
		}
		if out.AuditKeep, err = AuditKeep(ctx, tx, companyID); err != nil {
			return err
		}
		if out.AuditAnchor, err = audit.AnchorOf(ctx, tx, audit.CompanyChain(companyID)); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT ran_at, loki_at, loki_error FROM retention_runs WHERE company_id = $1`, companyID).
			Scan(&out.RanAt, &out.LokiAt, &out.LokiError)
		if errors.Is(err, pgx.ErrNoRows) {
			err = nil
		}
		return err
	})
	return out, err
}

// SetPeriods sets the company's periods of the kinds given, each within the owner's limits; one at its default is kept
// as none (so Loki's follows the kit's retention). The change goes in the company's audit log.
func SetPeriods(ctx context.Context, s *store.Store, accountID, companyID string, chosen map[Kind]int, lokiKeep int, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		lim, err := readLimits(ctx, tx, lokiKeep)
		if err != nil {
			return err
		}
		ps, err := periods(ctx, tx, companyID, lim, lokiKeep)
		if err != nil {
			return err
		}
		of := map[Kind]Period{}
		for _, p := range ps {
			of[p.Kind] = p
		}
		for _, k := range slices.Sorted(maps.Keys(chosen)) {
			p, ok := of[k]
			if d := chosen[k]; !ok || d < p.Least || d > p.Most {
				return &BadError{k}
			}
		}
		changed := map[string]any{}
		for _, k := range slices.Sorted(maps.Keys(chosen)) {
			p, d := of[k], chosen[k]
			if d == p.Default {
				d = 0
			}
			if d == p.Chosen {
				continue
			}
			changed[string(k)] = chosen[k]
			if d == 0 {
				_, err = tx.Exec(ctx, `DELETE FROM retention_periods WHERE company_id = $1 AND kind = $2`, companyID, k)
			} else {
				_, err = tx.Exec(ctx, `INSERT INTO retention_periods (company_id, kind, days, set_at, set_by) VALUES ($1, $2, $3, $4, $5)
				                       ON CONFLICT (company_id, kind) DO UPDATE SET days = $3, set_at = $4, set_by = $5`,
					companyID, k, d, now, accountID)
			}
			if err != nil {
				return err
			}
		}
		if len(changed) == 0 {
			return nil
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "retention.set", changed)
		return err
	})
}

// AuditKeep is the period of the company's audit log in days, as its newest signed state says (0: kept whole, as when
// it has none): what the server may cut, and wmanager-sign judges a cut by (v1.3, requirement 26b).
func AuditKeep(ctx context.Context, tx pgx.Tx, companyID string) (int, error) {
	return keepAt(ctx, tx, companyID, nil)
}

// keepAt is AuditKeep as of a time: by the newest state the server had taken then (nil: now).
func keepAt(ctx context.Context, tx pgx.Tx, companyID string, at *time.Time) (int, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
	                           AND ($2::timestamptz IS NULL OR created_at <= $2)
	                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID, at).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	var signed verify.Signed
	if err := json.Unmarshal(raw, &signed); err != nil {
		return 0, err
	}
	st, err := verify.ParseState(signed.Statement) // checked when kept
	if err != nil {
		return 0, err
	}
	return st.AuditKeep, nil
}

// CutKeep is the period a chain's cut is judged by (audit.Judge), in days (0: kept whole), as in force when it was
// cut: a company's, as the newest state the server had taken then signs it; the server's, as the owner had set it (the
// period the anchor keeps: the owner's setting is neither signed nor kept over time).
func CutKeep(ctx context.Context, s *store.Store, chain string, a *audit.Anchor) (int, error) {
	if a == nil {
		return 0, nil
	}
	company, ok := strings.CutPrefix(chain, "company:")
	if !ok {
		return a.Keep, nil
	}
	keep := 0
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		keep, err = keepAt(ctx, tx, company, &a.At)
		return err
	})
	return keep, err
}
