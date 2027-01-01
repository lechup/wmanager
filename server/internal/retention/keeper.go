package retention

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/activity"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/billing"
	"github.com/lechup/wmanager/server/internal/feed"
	"github.com/lechup/wmanager/server/internal/loki"
	"github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/reach"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// Again is how long after a company's deleting the next one is due: a day, less a little, as the Keeper looks every
// hour.
const Again = Day - 30*time.Minute

// Keeper deletes, each day, what each company keeps past its periods (docs/v1.3.md "26 Retention of logs and
// output"), in the server's own work.
type Keeper struct {
	Store    *store.Store
	LokiURL  string // the kit's Loki ("": none), whose tenant of a company is its id
	LokiKeep int    // its retention, in days (WMANAGER_LOKI_KEEP)
	FilesDir string // the companies' files (WMANAGER_FILES_DIR; "": none), removed with a company
	Client   *http.Client
	Log      *slog.Logger
	// State is a company's newest state (statements.NewestStateTx), whose groups are the units whose sums are kept
	// past the people's days (nil: the sites' only)
	State func(ctx context.Context, tx pgx.Tx, companyID string) (*verify.State, error)
}

// keepSums is whether a company's periods keep the sums past the days: theirs longer than the days (90 days).
func keepSums(ps []Period) bool {
	for _, p := range ps {
		if p.Kind == ActivitySums {
			return p.Days > activity.MaxPeriod
		}
	}
	return false
}

// Deleted is what a company's deleting deleted, by what.
type Deleted map[string]int64

// Run deletes the billing's counts past the owner's years, and, for each company not done in the last day, what it
// keeps past its periods; it asks the kit's Loki to delete the company's lines older than its period, when that is
// shorter than the kit's retention and the company has no Loki of its own.
func (k *Keeper) Run(ctx context.Context, now time.Time) error {
	// The companies closed 7 days ago, first: deleted, each hour (v1.3, requirement 26c)
	removeErr := k.removeClosed(ctx, now)
	// The employees' accounts of a passkey alone left with no binding, each hour (v1.5, part 44d-2)
	if n, err := records.RemoveUnbound(ctx, k.Store); err != nil {
		removeErr = errors.Join(removeErr, fmt.Errorf("removing the accounts of a passkey alone left unbound: %w", err))
	} else if n > 0 && k.Log != nil {
		k.Log.Info("retention: removed employees' accounts of a passkey alone left unbound", "accounts", n)
	}
	var companies []string
	auditDays := 0
	err := k.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		lim, err := readLimits(ctx, tx, k.LokiKeep)
		if err != nil {
			return err
		}
		// The counts for invoices, kept after a company's removal too, and the computers' names with them at most
		before := billing.Month(now.AddDate(-lim.BillingYears, 0, 0))
		if _, err := tx.Exec(ctx, `DELETE FROM billing_counts WHERE month < $1`, before); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM billing_computers WHERE month < $1`, before); err != nil {
			return err
		}
		auditDays = lim.AuditDays
		rows, err := tx.Query(ctx, `SELECT id FROM companies ORDER BY id`)
		if err != nil {
			return err
		}
		companies, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return errors.Join(removeErr, err)
	}
	errs := []error{removeErr}
	// The server's own audit log past the owner's period (26b), once a day (each cut is an entry of its own), in a
	// transaction of its own: a failure doesn't hold the companies back
	if auditDays > 0 {
		if err := k.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
			a, err := audit.AnchorOf(ctx, tx, audit.ServerChain)
			if err != nil || (a != nil && a.At.After(now.Add(-Again))) {
				return err
			}
			_, n, err := audit.Cut(ctx, tx, audit.ServerChain, "", auditDays)
			if n > 0 && k.Log != nil {
				k.Log.Info("retention: cut the server's audit log past the owner's period", "entries", n)
			}
			return err
		}); err != nil {
			errs = append(errs, fmt.Errorf("cutting the server's audit log: %w", err))
		}
	}
	for _, c := range companies {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := k.company(ctx, c, now); err != nil {
			errs = append(errs, fmt.Errorf("the company %s: %w", c, err))
		}
	}
	return errors.Join(errs...)
}

// company deletes what the company keeps past its periods, once a day (the first server to take its turn: another
// waits on the row, then finds it done).
func (k *Keeper) company(ctx context.Context, companyID string, now time.Time) error {
	deleted := Deleted{}
	var lokiEnd time.Time
	err := k.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO retention_runs (company_id) VALUES ($1) ON CONFLICT DO NOTHING`, companyID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE retention_runs SET ran_at = $2 WHERE company_id = $1 AND (ran_at IS NULL OR ran_at <= $3)`,
			companyID, now, now.Add(-Again))
		if err != nil || tag.RowsAffected() == 0 {
			deleted = nil
			return err
		}
		lim, err := readLimits(ctx, tx, k.LokiKeep)
		if err != nil {
			return err
		}
		ps, err := periods(ctx, tx, companyID, lim, k.LokiKeep)
		if err != nil {
			return err
		}
		del := func(what, sql string, args ...any) error {
			tag, err := tx.Exec(ctx, sql, append([]any{companyID}, args...)...)
			if err == nil && tag.RowsAffected() > 0 {
				deleted[what] += tag.RowsAffected()
			}
			return err
		}
		// The company's events for the receivers, kept a week (v1.3, 21a)
		if n, err := feed.Prune(ctx, tx, companyID, now.Add(-feed.Keep)); err != nil {
			return fmt.Errorf("events: %w", err)
		} else if n > 0 {
			deleted["company_events"] = n
		}
		// Each unit's and site's sum of each day of at least 5 people about to go (below), kept with no names (v1.5,
		// part 44c-4b-2), unless their period keeps none past the days. In a savepoint: one failing is logged, the
		// days deleted at their time even so (the people's days aren't kept past their 90 days for the sums)
		if keepSums(ps) {
			sp, err := tx.Begin(ctx)
			if err != nil {
				return err
			}
			var state func() (*verify.State, error)
			if k.State != nil {
				state = func() (*verify.State, error) { return k.State(ctx, sp, companyID) }
			}
			if _, err := activity.Keep(ctx, sp, companyID, now, state); err != nil {
				if err := sp.Rollback(ctx); err != nil {
					return err
				}
				if k.Log != nil {
					k.Log.Error("retention: keeping the units' and sites' sums of the days past the 90", "company", companyID, "err", err)
				}
			} else if err := sp.Commit(ctx); err != nil {
				return err
			}
		}
		var devicesCut, checksCut time.Time // (none deleted without the kind)
		for _, p := range ps {
			cut := Cut(now, p.Days)
			var err error
			switch p.Kind {
			case Runs:
				// The runs, with their output and the files they left; the names of the computers the billing counted
				// (a month once it ended before the cut)
				err = errors.Join(
					del("job_runs", `DELETE FROM job_runs WHERE company_id = $1 AND coalesce(ended_at, expires) < $2`, cut),
					del("action_runs", `DELETE FROM action_runs WHERE company_id = $1 AND coalesce(ended_at, expires) < $2`, cut),
					del("billing_computers", `DELETE FROM billing_computers WHERE company_id = $1 AND month < $2`, billing.Month(cut)))
			case Loki:
				var own bool
				if err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM company_loki WHERE company_id = $1)`, companyID).Scan(&own); err == nil &&
					!own && k.LokiURL != "" && p.Days < k.LokiKeep {
					lokiEnd = cut
				}
			case Events:
				err = errors.Join(
					del("security_events", `DELETE FROM security_events WHERE company_id = $1 AND received_at < $2`, cut),
					del("security_event_drops", `DELETE FROM security_event_drops WHERE company_id = $1 AND hour < $2`, cut),
					del("security_event_gaps", `DELETE FROM security_event_gaps WHERE company_id = $1 AND received_at < $2`, cut))
			case Inventory:
				// What the history knows from moves with it (inventory.Take does the same at each report). Each
				// computer's row first, then its changes, as Take locks them: a computer with changes before the cut
				// has its first report before it too
				err = errors.Join(
					del("", `UPDATE inventories SET first_at = $2 WHERE company_id = $1 AND first_at < $2`, cut),
					del("inventory_changes", `DELETE FROM inventory_changes WHERE company_id = $1 AND at < $2`, cut))
			case Alerts:
				err = del("alerts", `DELETE FROM alerts WHERE company_id = $1 AND ended_at < $2`, cut)
			case Addresses:
				err = del("computer_addresses", `DELETE FROM computer_addresses WHERE company_id = $1 AND ended_at < $2`, cut)
			case Reports:
				err = del("compliance_reports", `DELETE FROM compliance_reports WHERE company_id = $1 AND month < $2`, cut)
			case Diagnostics:
				// A file is kept its period from when it began, as the period is now (statements.PutActionFilePart sets it)
				err = errors.Join(
					del("", `UPDATE action_files SET expires = created_at + make_interval(days => $2)
					         WHERE company_id = $1 AND expires <> created_at + make_interval(days => $2)`, p.Days),
					del("action_files", `DELETE FROM action_files WHERE company_id = $1 AND expires <= $2`, now))
			case Leavers:
				// An entry of one who left, once no account of theirs is made on a computer (requirement 31), with
				// their lines in the records' holders (record_holders goes with the employee)
				err = del("employees", `DELETE FROM employees WHERE company_id = $1 AND left_on < $2 AND NOT account_made`,
					time.Date(cut.UTC().Year(), cut.UTC().Month(), cut.UTC().Day(), 0, 0, 0, 0, time.UTC))
			case Devices:
				devicesCut = cut // after the networks' work, below
			case Checks:
				checksCut = cut // after the networks' work, below
			case ActivitySums:
				err = del("activity_sums", `DELETE FROM activity_sums WHERE company_id = $1 AND day < $2::date`, cut.UTC().Format(time.DateOnly))
			}
			if err != nil {
				return fmt.Errorf("%s: %w", p.Kind, err)
			}
		}
		// The networks without a site, and the computers' sightings in networks and their adapters' MAC addresses, not
		// seen for 90 days, and the networks' work asked 90 days ago (v1.4): after the inventories' rows, as
		// inventory.Take locks them
		nets, sightings, macs, err := networks.Prune(ctx, tx, companyID, now)
		if err != nil {
			return fmt.Errorf("networks: %w", err)
		}
		work, err := networks.PruneWork(ctx, tx, companyID, now)
		if err != nil {
			return fmt.Errorf("network work: %w", err)
		}
		// A network's devices not seen since the cut, the days' random addresses' counts before it (v1.4): after the
		// work, as work.Took locks its rows before the devices'
		devices, days, err := networks.PruneDevices(ctx, tx, companyID, devicesCut)
		if err != nil {
			return fmt.Errorf("%s: %w", Devices, err)
		}
		// The watched devices' checks before the cut (v1.4, part 38a-2), the links' measurements and the addresses
		// networks were seen from (part 38c-2)
		checks, err := networks.PruneChecks(ctx, tx, companyID, checksCut)
		if err != nil {
			return fmt.Errorf("%s: %w", Checks, err)
		}
		links, addresses, err := networks.PruneLink(ctx, tx, companyID, checksCut)
		if err != nil {
			return fmt.Errorf("%s: %w", Checks, err)
		}
		// the minutes its networks reached the server and the outages its computers told (part 38c-2b)
		reached, outages, err := reach.Prune(ctx, tx, companyID, checksCut)
		if err != nil {
			return fmt.Errorf("%s: %w", Checks, err)
		}
		// The people's days on the computers and the computers' own, 90 days after their day (v1.5, part 44c-1)
		activityDays, err := activity.Prune(ctx, tx, companyID, now)
		if err != nil {
			return fmt.Errorf("activity: %w", err)
		}
		for what, n := range map[string]int64{"activity_days": activityDays, "networks": nets, "network_computers": sightings, "computer_macs": macs, "network_work": work,
			"network_devices": devices, "network_random": days, "device_checks": checks, "link_checks": links,
			"network_addresses": addresses, "network_reached": reached, "network_outages": outages} {
			if n > 0 {
				deleted[what] = n
			}
		}
		return nil
	})
	if err != nil || deleted == nil {
		return err
	}
	// The audit log past the period its newest signed state says (26b), never its newest entry, in a transaction of
	// its own: a failure keeps the deleting above, and is tried again the next day
	cutErr := k.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// The company's row first, as a state's keeping takes it (statements.SubmitState): a state kept meanwhile is
		// kept before the period is read here, and seen, or after the cut, and newer than it, so that the cut is judged
		// by the period it was made with (CutKeep, by the states' times)
		if _, err := tx.Exec(ctx, `SELECT 1 FROM companies WHERE id = $1 FOR NO KEY UPDATE`, companyID); err != nil {
			return err
		}
		keep, err := AuditKeep(ctx, tx, companyID)
		if err != nil || keep == 0 {
			return err
		}
		_, n, err := audit.Cut(ctx, tx, audit.CompanyChain(companyID), companyID, keep)
		if n > 0 {
			deleted["audit_log"] = n
		}
		return err
	})
	if cutErr != nil {
		cutErr = fmt.Errorf("cutting the audit log: %w", cutErr)
		delete(deleted, "audit_log")
	}
	delete(deleted, "")
	if len(deleted) > 0 && k.Log != nil {
		k.Log.Info("retention: deleted what the company keeps past its periods", "company", companyID, "deleted", map[string]int64(deleted))
	}
	if lokiEnd.IsZero() {
		return cutErr
	}
	// Loki's lines older than its retention are gone already: the request covers those since, and a day more
	start := now.Add(-time.Duration(k.LokiKeep+1) * Day)
	asked := loki.Delete(ctx, k.Client, loki.Target{URL: k.LokiURL, Tenant: companyID}, loki.Lines, start, lokiEnd)
	why := ""
	if asked != nil {
		why = truncate(asked.Error(), 300)
	}
	if err := k.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE retention_runs SET loki_at = $2, loki_error = $3 WHERE company_id = $1`, companyID, now, why)
		return err
	}); err != nil {
		return errors.Join(cutErr, asked, err)
	}
	if asked != nil {
		return errors.Join(cutErr, fmt.Errorf("asking Loki to delete its lines: %w", asked))
	}
	return cutErr
}

// Loop runs the Keeper every while, until the context ends.
func (k *Keeper) Loop(ctx context.Context, every time.Duration, now func() time.Time) {
	for {
		if err := k.Run(ctx, now()); err != nil && ctx.Err() == nil && k.Log != nil {
			k.Log.Warn("retention: deleting what the companies keep past their periods", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// truncate is s cut to n bytes, a broken rune left out.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
