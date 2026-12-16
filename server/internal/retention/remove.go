package retention

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/loki"
	"github.com/lechup/wmanager/server/internal/notices"
	"github.com/lechup/wmanager/server/internal/store"
)

// LokiWait is how long past a company's time of deletion the Keeper waits for the kit's Loki to take the request to
// delete its lines, trying each hour; then the company is deleted all the same, Loki's answer in the audit entry
// (its lines go with the kit's retention).
const LokiWait = Day

// removeClosed deletes the companies closed accounts.DeleteAfter ago or more, by the database's clock (v1.3,
// requirement 26c, decided 2026-12-16): first the kit's Loki is asked to delete the company's lines, then the
// database deletes the company with its audit chain and the accounts it leaves in no company (wm_company_delete),
// the server's audit log gets company.deleted, and its administrators and the owner of the server an e-mail; then
// its folder of files is removed (and one left by a stop in between, at a later run).
func (k *Keeper) removeClosed(ctx context.Context, now time.Time) error {
	var dues []due
	err := k.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, closed_at, created_at, closed_at <= now() - make_interval(secs => $2)
		                            FROM companies WHERE closed_at <= now() - make_interval(secs => $1) ORDER BY closed_at, id`,
			accounts.DeleteAfter.Seconds(), (accounts.DeleteAfter + LokiWait).Seconds())
		if err != nil {
			return err
		}
		dues, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (due, error) {
			var d due
			return d, r.Scan(&d.id, &d.closed, &d.created, &d.waited)
		})
		return err
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range dues {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := k.remove(ctx, d, now); err != nil {
			errs = append(errs, fmt.Errorf("deleting the company %s: %w", d.id, err))
		}
	}
	if err := k.sweepFiles(ctx); err != nil {
		errs = append(errs, fmt.Errorf("removing the files of companies deleted: %w", err))
	}
	return errors.Join(errs...)
}

// due is a company closed accounts.DeleteAfter ago; waited, LokiWait more (both by the database's clock).
type due struct {
	id              string
	closed, created time.Time
	waited          bool
}

// remove deletes one closed company.
func (k *Keeper) remove(ctx context.Context, d due, now time.Time) error {
	companyID := d.id
	// The kit's Loki first (a company with a Loki of its own may have sent lines to the kit's before): once the
	// company is gone, nothing names its tenant
	lokiAnswer := "none"
	if k.LokiURL != "" {
		err := loki.Delete(ctx, k.Client, loki.Target{URL: k.LokiURL, Tenant: companyID}, loki.Lines, d.created.Add(-Day), now)
		switch {
		case err == nil:
			lokiAnswer = "requested"
		case !d.waited:
			return fmt.Errorf("the kit's Loki, asked to delete its lines (tried again in an hour): %w", err)
		default:
			lokiAnswer = truncate(err.Error(), 300)
		}
	}
	var name string
	var n int
	err := k.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// Who is told: its administrators and the owner of the server, in its language; read before it goes
		var lang string
		var emails []string
		err := tx.QueryRow(ctx, `SELECT c.name, coalesce(l.lang, 'en'),
		                                coalesce((SELECT array_agg(DISTINCT a.email ORDER BY a.email) FROM accounts a
		                                          WHERE NOT a.disabled AND (a.is_owner OR EXISTS (
		                                              SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.company_id = c.id AND m.role = 'admin'))), '{}')
		                         FROM companies c LEFT JOIN alert_settings l ON l.company_id = c.id
		                         WHERE c.id = $1 FOR UPDATE OF c`, companyID).Scan(&name, &lang, &emails)
		if errors.Is(err, pgx.ErrNoRows) {
			return errGone // deleted by another server
		} else if err != nil {
			return err
		}
		var pe *pgconn.PgError
		var seq *int64
		var hash []byte
		if err := tx.QueryRow(ctx, `SELECT accounts_deleted, head_seq, head_hash FROM wm_company_delete($1)`, companyID).
			Scan(&n, &seq, &hash); errors.As(err, &pe) && pe.ConstraintName == "companies_delete_after" {
			return errGone // opened again since it was read
		} else if err != nil {
			return err
		}
		// The chain's last head, which the heads kept off the server's host (wmanager-sign's, a SIEM's, Loki's) match
		details := map[string]any{"company": companyID, "name": name, "closed_at": d.closed.UTC().Format(time.RFC3339),
			"accounts_deleted": n, "loki": lokiAnswer}
		if seq != nil {
			details["seq"], details["hash"] = *seq, hex.EncodeToString(hash)
		}
		if _, err := audit.Append(ctx, tx, audit.ServerChain, "", "system", "company.deleted", details); err != nil {
			return err
		}
		// (the e-mail says the kit's Loki deletes its computers' lines only when it was asked and took it)
		kind := "removal.deleted"
		if lokiAnswer != "requested" {
			kind = "removal.deletednoloki"
		}
		return notices.AddGone(ctx, tx, name, emails, lang, kind,
			map[string]string{"closed_at": d.closed.UTC().Format("2006-01-02 15:04 UTC")}, now)
	})
	if errors.Is(err, errGone) {
		return nil
	} else if err != nil {
		return err
	}
	if k.Log != nil {
		k.Log.Info("deleted a company closed 7 days ago", "company", companyID, "accounts_deleted", n, "loki", lokiAnswer)
	}
	if k.FilesDir != "" {
		if err := os.RemoveAll(filepath.Join(k.FilesDir, companyID)); err != nil {
			return fmt.Errorf("its files (removed at a later run): %w", err)
		}
	}
	return nil
}

var errGone = errors.New("retention: the company is gone, or open again")

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// sweepFiles removes the folders of files (wmanager-sign add-file, WMANAGER_FILES_DIR/<company>) of the companies
// deleted in the last 30 days (company.deleted in the server's audit log) whose folder is still there: a stop, or a
// failure, after the company was deleted. Only those: a database restored from an older dump, or a new one, doesn't
// have the companies made after it, whose folders stay.
func (k *Keeper) sweepFiles(ctx context.Context) error {
	if k.FilesDir == "" {
		return nil
	}
	entries, err := os.ReadDir(k.FilesDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() && uuidRe.MatchString(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	if len(ids) == 0 {
		return nil
	}
	var gone []string
	if err := k.Store.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT d.id FROM (SELECT DISTINCT substring(convert_from(l.entry, 'UTF8') from '"company":"([0-9a-f-]{36})"') AS id
		                                              FROM audit_log l WHERE l.chain = 'server' AND l.added > now() - interval '30 days'
		                                              AND convert_from(l.entry, 'UTF8') LIKE '%"action":"company.deleted"%') d
		                            WHERE d.id = ANY($1) AND NOT EXISTS (SELECT 1 FROM companies c WHERE c.id::text = d.id)`, ids)
		if err != nil {
			return err
		}
		gone, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		return err
	}
	var errs []error
	for _, id := range gone {
		if err := os.RemoveAll(filepath.Join(k.FilesDir, id)); err != nil {
			errs = append(errs, err)
		} else if k.Log != nil {
			k.Log.Info("removed the files of a company deleted", "company", id)
		}
	}
	return errors.Join(errs...)
}
