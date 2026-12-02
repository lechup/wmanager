package alerts

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/store"
)

// Keep is how long an alert is kept once it ended.
const Keep = 90 * 24 * time.Hour

// RunsWithin is how far back a run that failed is looked for: one older is no news, and one each evaluation found
// already has its alert.
const RunsWithin = 24 * time.Hour

// Facts are what the server knows of one computer for its alerts.
type Facts struct {
	Computer    string
	LastContact time.Time      // its last contact, or its enrollment without one
	Inventory   map[string]any // the parts of the newest report read; nil without a report
	Now         map[string]any
	// PendingSince is since when a restart is pending, as far as known: the last change of the report's
	// updates.reboot_pending, or the first report
	PendingSince time.Time
}

// Condition is one thing wrong with a computer now: an alert's kind, subject and detail (see Alert).
type Condition struct {
	Kind, Subject, Detail string
}

// days is n days.
func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

func number(v any) (float64, bool) { f, ok := v.(float64); return f, ok }

func section(m map[string]any, name string) map[string]any {
	v, _ := m[name].(map[string]any)
	return v
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// Conditions are what is wrong with the computer now, of the kinds on, by the settings' thresholds. A report's values
// are the computer's own words, so none is taken to be of the kind it should be: a value of another kind is nothing
// wrong.
func Conditions(s Settings, f Facts, now time.Time) []Condition {
	var out []Condition
	if s.On(Off) && now.Sub(f.LastContact) >= days(s.OffDays) {
		out = append(out, Condition{Off, "", f.LastContact.UTC().Format("2006-01-02")})
	}
	if f.Inventory == nil {
		return out
	}
	if s.On(Disk) {
		for _, drive := range slices.Sorted(func(yield func(string) bool) {
			for k := range section(f.Now, "disks") {
				if !yield(k) {
					return
				}
			}
		}) {
			d, _ := section(f.Now, "disks")[drive].(map[string]any)
			pct, ok1 := number(d["free_pct"])
			gb, ok2 := number(d["free_gb"])
			if ok1 && ok2 && pct < float64(s.DiskPct) && gb < float64(s.DiskGB) {
				out = append(out, Condition{Disk, drive, fmt.Sprintf("%s GB (%s %%)", num(gb), num(pct))})
			}
		}
	}
	if pending, _ := section(f.Inventory, "updates")["reboot_pending"].(bool); s.On(Restart) && pending && !f.PendingSince.IsZero() &&
		now.Sub(f.PendingSince) >= days(s.RestartDays) {
		out = append(out, Condition{Restart, "", f.PendingSince.UTC().Format("2006-01-02")})
	}
	if mode, _ := section(f.Inventory, "defender")["mode"].(string); s.On(Defender) && strings.EqualFold(mode, "Normal") {
		if age, ok := number(section(f.Now, "defender")["signature_age_days"]); ok && age > float64(s.DefenderDays) {
			out = append(out, Condition{Defender, "", num(age)})
		}
	}
	if s.On(Health) {
		for _, i := range inventory.HealthOf(f.Inventory, f.Now, now) {
			out = append(out, Condition{Health, i.Kind + ":" + i.Of, i.Value})
		}
	}
	return out
}

func object(raw []byte) map[string]any {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return map[string]any{}
	}
	return m
}

// Evaluate evaluates each company's alerts (EvaluateCompany).
func Evaluate(ctx context.Context, s *store.Store, now time.Time) error {
	var companies []string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM companies ORDER BY id`)
		if err != nil {
			return err
		}
		companies, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range companies {
		if err := EvaluateCompany(ctx, s, c, now); err != nil {
			errs = append(errs, fmt.Errorf("alerts of the company %s: %w", c, err))
		}
	}
	return errors.Join(errs...)
}

type key struct{ computer, kind, subject string }

// EvaluateCompany evaluates the company's alerts now, by its settings: an alert opens for each condition without one
// open, an open alert ends when its condition is gone (or its kind turned off), and each run that failed since the
// company's alerts are evaluated gets its alert, ended at once; each start and end an event. Ended alerts older than
// Keep go. One server evaluates a company at a time.
func EvaluateCompany(ctx context.Context, s *store.Store, companyID string, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtext('wmanager.alerts'), hashtext($1))`, companyID).
			Scan(&locked); err != nil || !locked {
			return err
		}
		set, err := settingsOf(ctx, tx, companyID)
		if err != nil {
			return err
		}
		var since time.Time
		if err := tx.QueryRow(ctx, `INSERT INTO alert_marks (company_id, since) VALUES ($1, $2)
		                            ON CONFLICT (company_id) DO UPDATE SET since = alert_marks.since RETURNING since`,
			companyID, now).Scan(&since); err != nil {
			return err
		}

		// What is wrong now
		want := map[key]Condition{}
		rows, err := tx.Query(ctx, `
			SELECT c.id, coalesce(c.last_contact, c.enrolled_at), i.computer_id IS NOT NULL,
			       i.inventory->'defender', i.now->'defender', i.now->'disks', i.inventory->'updates',
			       i.inventory->'physical_disks', i.now->'physical_disks', i.now->'battery', i.inventory->'activation',
			       i.inventory->'certificates',
			       greatest(i.first_at, (SELECT max(ch.at) FROM inventory_changes ch
			                             WHERE ch.computer_id = c.id AND ch.company_id = c.company_id
			                               AND (ch.path = '{updates,reboot_pending}' OR ch.path = '{}')))
			FROM computers c LEFT JOIN inventories i ON i.computer_id = c.id AND i.company_id = c.company_id
			WHERE c.company_id = $1`, companyID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var f Facts
			var reported bool
			var def, defNow, disks, updates, pd, pdNow, bat, act, certs []byte
			var pending *time.Time
			if err := rows.Scan(&f.Computer, &f.LastContact, &reported, &def, &defNow, &disks, &updates, &pd, &pdNow, &bat, &act,
				&certs, &pending); err != nil {
				rows.Close()
				return err
			}
			if reported {
				f.Inventory = map[string]any{"defender": object(def), "updates": object(updates), "physical_disks": object(pd),
					"activation": object(act), "certificates": object(certs)}
				f.Now = map[string]any{"defender": object(defNow), "disks": object(disks), "physical_disks": object(pdNow),
					"battery": object(bat)}
			}
			if pending != nil {
				f.PendingSince = *pending
			}
			for _, c := range Conditions(set, f, now) {
				want[key{f.Computer, c.Kind, c.Subject}] = c
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		// The open alerts: those whose condition is gone end
		open := map[key]bool{}
		var gone []int64
		rows, err = tx.Query(ctx, `SELECT id, computer_id, kind, subject FROM alerts
		                           WHERE company_id = $1 AND ended_at IS NULL AND kind <> ALL($2)`, companyID, []string{Job, Action})
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			var k key
			if err := rows.Scan(&id, &k.computer, &k.kind, &k.subject); err != nil {
				rows.Close()
				return err
			}
			if _, ok := want[k]; ok {
				open[k] = true
			} else {
				gone = append(gone, id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(gone) > 0 {
			if _, err := tx.Exec(ctx, `
				WITH e AS (UPDATE alerts SET ended_at = $2 WHERE company_id = $1 AND id = ANY($3) AND ended_at IS NULL RETURNING id)
				INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, true, $2 FROM e ORDER BY id`,
				companyID, now, gone); err != nil {
				return err
			}
		}

		// The new ones start, in a steady order
		var starts []key
		for k := range want {
			if !open[k] {
				starts = append(starts, k)
			}
		}
		slices.SortFunc(starts, func(a, b key) int {
			return cmp.Or(strings.Compare(a.computer, b.computer), slices.Index(Kinds, a.kind)-slices.Index(Kinds, b.kind),
				strings.Compare(a.subject, b.subject))
		})
		for _, k := range starts {
			if _, err := tx.Exec(ctx, `
				WITH a AS (INSERT INTO alerts (company_id, computer_id, kind, subject, detail, started_at) VALUES ($1, $2, $3, $4, $5, $6)
				           ON CONFLICT (company_id, computer_id, kind, subject) WHERE ended_at IS NULL DO NOTHING RETURNING id)
				INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, $6 FROM a`,
				companyID, k.computer, k.kind, k.subject, want[k].Detail, now); err != nil {
				return err
			}
		}

		// The runs that failed or were refused since the alerts are evaluated, within RunsWithin, each once
		from := now.Add(-RunsWithin)
		if since.After(from) {
			from = since
		}
		const why = `CASE WHEN r.exit_code IS NOT NULL THEN 'exit ' || r.exit_code WHEN r.reason <> '' THEN left(r.reason, 200) ELSE r.status END`
		if set.On(Job) {
			if _, err := tx.Exec(ctx, `
				WITH a AS (INSERT INTO alerts (company_id, computer_id, kind, subject, detail, started_at, ended_at)
				           SELECT r.company_id, r.computer_id, 'job', r.job, `+why+`, r.ended_at, r.ended_at FROM job_runs r
				           WHERE r.company_id = $1 AND r.status IN ('failed', 'refused') AND r.ended_at >= $2
				             AND NOT EXISTS (SELECT 1 FROM alerts x WHERE x.company_id = r.company_id AND x.computer_id = r.computer_id
				                                                     AND x.kind = 'job' AND x.subject = r.job)
				           ORDER BY r.ended_at, r.seq
				           RETURNING id, started_at)
				INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, started_at FROM a ORDER BY id`,
				companyID, from); err != nil {
				return err
			}
		}
		if set.On(Action) {
			if _, err := tx.Exec(ctx, `
				WITH a AS (INSERT INTO alerts (company_id, computer_id, kind, subject, detail, started_at, ended_at)
				           SELECT r.company_id, r.computer_id, 'action', r.id, r.action || ': ' || `+why+`, r.ended_at, r.ended_at
				           FROM action_runs r
				           WHERE r.company_id = $1 AND r.status IN ('failed', 'refused') AND r.ended_at >= $2
				             AND NOT EXISTS (SELECT 1 FROM alerts x WHERE x.company_id = r.company_id AND x.computer_id = r.computer_id
				                                                     AND x.kind = 'action' AND x.subject = r.id)
				           ORDER BY r.ended_at, r.seq
				           RETURNING id, started_at)
				INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, started_at FROM a ORDER BY id`,
				companyID, from); err != nil {
				return err
			}
		}

		_, err = tx.Exec(ctx, `DELETE FROM alerts WHERE company_id = $1 AND ended_at < $2`, companyID, now.Add(-Keep))
		return err
	})
}

// Loop evaluates the alerts every so often until ctx ends; an evaluation that failed is tried again at the next turn.
func Loop(ctx context.Context, s *store.Store, every time.Duration, now func() time.Time, log *slog.Logger) {
	for {
		if err := Evaluate(ctx, s, now()); err != nil && ctx.Err() == nil {
			log.Warn("the alerts couldn't be evaluated", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}
