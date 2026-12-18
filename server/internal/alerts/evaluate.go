package alerts

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/events"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/store"
)

// RunsWithin is how far back a run that failed is looked for: one older is no news, and one each evaluation found
// already has its alert.
const RunsWithin = 24 * time.Hour

// MaxDrives is the most drives with low space that are an alert each, a computer's first by their names: a report is
// the computer's own, and thousands of drives in it would only bury the other alerts. Past them, one alert of the
// kind with no subject says how many more (the hardware's health has its own, inventory.MaxDisks and
// inventory.MaxCertificates).
const MaxDrives = 26

// MaxAccounts is the most employees' accounts without a password of their own that are an alert each, a computer's
// first by their names (as MaxDrives); past them, one alert of the kind with no subject says how many more.
const MaxAccounts = 20

// Facts are what the server knows of one computer for its alerts.
type Facts struct {
	Computer    string
	LastContact time.Time      // its last contact, or its enrollment without one
	Inventory   map[string]any // the parts of the newest report read; nil without a report
	Now         map[string]any
	// PendingSince is since when a restart is pending, as far as known: the last change of the report's
	// updates.reboot_pending, or the first report; or the computer's last start (now.last_boot), when later: the
	// reports are a day apart, so a restart and a restart needed again between two of them change nothing
	PendingSince time.Time
	// WarrantyUntil is the end of the warranty its hardware record names (nil for none)
	WarrantyUntil *time.Time
	// PasswordSince are its employees' accounts (the inventory's local_accounts with an employee's mark, local ones),
	// enabled and without a password of their own ("password not required": as employee-join leaves one until the
	// payload's hourly run sees the employee's own, and an empty one can't be otherwise above the minimum length), by
	// name: since when, as far as the inventory knows: the last change of the account's enabled, mark or "password
	// required", or the first report (v1.3, requirement 31). Not a report of too many changes to keep each (one of
	// path {}): a feature update's would hold every open alert of the kind back a day
	PasswordSince map[string]time.Time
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

// drives are the report's drives by their names as an alert's subject (inventory.Bounded), and whether it has them
// (its "now" part's disks).
func drives(f Facts) (map[string]map[string]any, bool) {
	disks, ok := f.Now["disks"].(map[string]any)
	if !ok || disks == nil {
		return nil, false
	}
	out := make(map[string]map[string]any, len(disks))
	for name, v := range disks {
		d, _ := v.(map[string]any)
		out[inventory.Bounded(name)] = d
	}
	return out, true
}

// Conditions are what is wrong with the computer now, of the kinds on, by the settings' thresholds. A report's values
// are the computer's own words, so none is taken to be of the kind it should be: a value of another kind is nothing
// wrong; and a subject from them is inventory.Bounded, at most so many of a kind (MaxDrives).
func Conditions(s Settings, f Facts, now time.Time) []Condition {
	var out []Condition
	if s.On(Off) && now.Sub(f.LastContact) >= days(s.OffDays) {
		out = append(out, Condition{Off, "", f.LastContact.UTC().Format("2006-01-02")})
	}
	if u := f.WarrantyUntil; s.On(Warranty) && u != nil && !now.Before(u.Add(-days(WarrantyDays))) && now.Before(u.Add(days(1))) {
		out = append(out, Condition{Warranty, "", u.UTC().Format("2006-01-02")})
	}
	if f.Inventory == nil {
		return out
	}
	if s.On(Disk) {
		low := 0
		ds, _ := drives(f)
		for _, drive := range slices.Sorted(maps.Keys(ds)) {
			d := ds[drive]
			pct, ok1 := number(d["free_pct"])
			gb, ok2 := number(d["free_gb"])
			if ok1 && ok2 && pct < float64(s.DiskPct) && gb < float64(s.DiskGB) {
				if low++; low <= MaxDrives {
					out = append(out, Condition{Disk, drive, fmt.Sprintf("%s GB (%s %%)", num(gb), num(pct))})
				}
			}
		}
		if low > MaxDrives {
			out = append(out, Condition{Disk, "", strconv.Itoa(low - MaxDrives)})
		}
	}
	if pending, _ := section(f.Inventory, "updates")["reboot_pending"].(bool); s.On(Restart) && pending && !f.PendingSince.IsZero() {
		since := f.PendingSince
		if b, ok := f.Now["last_boot"].(string); ok {
			if t, err := time.Parse(time.RFC3339, b); err == nil && t.After(since) && !t.After(now) {
				since = t
			}
		}
		if now.Sub(since) >= days(s.RestartDays) {
			out = append(out, Condition{Restart, "", since.UTC().Format("2006-01-02")})
		}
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
	if s.On(Password) {
		n := 0
		for _, name := range slices.Sorted(maps.Keys(f.PasswordSince)) {
			if since := f.PasswordSince[name]; now.Sub(since) >= PasswordAfter {
				if n++; n <= MaxAccounts {
					out = append(out, Condition{Password, inventory.Bounded(name), since.UTC().Format("2006-01-02 15:04")})
				}
			}
		}
		if n > MaxAccounts {
			out = append(out, Condition{Password, "", strconv.Itoa(n - MaxAccounts)})
		}
	}
	return out
}

// Known says whether the facts tell whether the condition of an alert of the kind and subject holds: a part the
// newest report lacks (one the computer couldn't read: its "now" part isn't kept from before) or a value of another
// kind tells nothing, and the alert stays open rather than end and start again with the next report. A drive or a
// disk the report no longer has is gone: its alert ends; so does the alert of the drives past MaxDrives when they
// are no more.
func Known(f Facts, kind, subject string) bool {
	has := func(m map[string]any, name string) (map[string]any, bool) {
		v, ok := m[name].(map[string]any)
		return v, ok && v != nil
	}
	if kind == Off || kind == Warranty { // not the inventory's: always known
		return true
	}
	if f.Inventory == nil {
		return false
	}
	switch kind {
	case Disk:
		ds, ok := drives(f)
		if !ok {
			return false
		}
		d, there := ds[subject]
		if !there {
			return true
		}
		_, ok1 := number(d["free_pct"])
		_, ok2 := number(d["free_gb"])
		return ok1 && ok2
	case Restart:
		_, ok := section(f.Inventory, "updates")["reboot_pending"].(bool)
		return ok
	case Defender:
		mode, ok := section(f.Inventory, "defender")["mode"].(string)
		if !ok || !strings.EqualFold(mode, "Normal") {
			return ok
		}
		_, ok = number(section(f.Now, "defender")["signature_age_days"])
		return ok
	case Health:
		var ok bool
		switch k, _, _ := strings.Cut(subject, ":"); k {
		case "wear", "wearmore":
			_, ok = has(f.Now, "physical_disks")
		case "battery":
			_, ok = has(f.Now, "battery")
		case "disk", "diskmore":
			_, ok = has(f.Inventory, "physical_disks")
		case "activation":
			_, ok = section(f.Inventory, "activation")["licensed"].(bool)
		case "certificate", "expired", "certificatemore":
			_, ok = has(f.Inventory, "certificates")
		default:
			ok = true
		}
		return ok
	case Password: // an account the report no longer has, or one with a password of its own now: its alert ends
		_, ok := has(f.Inventory, "local_accounts")
		return ok
	}
	return true
}

// same is what an alert is matched by besides its computer and kind: its subject, but a certificate's alert is the
// same before and after the certificate's expiry (its subject as when it started).
func same(kind, subject string) string {
	if of, ok := strings.CutPrefix(subject, "expired:"); ok && kind == Health {
		return "certificate:" + of
	}
	return subject
}

// object is a part of a report as stored, nil when it has none (or one that isn't an object).
func object(raw []byte) map[string]any {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// Evaluate evaluates each company's alerts (EvaluateCompany), and removes the ids of the events' sends past their time
// (what the companies keep past their periods goes each day: retention.Keeper).
func Evaluate(ctx context.Context, s *store.Store, now time.Time) error {
	var companies []string
	// The ids of the events' sends past their time (requirement 29): in a transaction of their own, whose failure is
	// said and stops no alert
	var pruned error
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { return events.Prune(ctx, tx, now) }); err != nil {
		pruned = fmt.Errorf("pruning the ids of the events' sends: %w", err)
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// (not a closed company's: its computers are refused, so none would be seen; v1.3, requirement 26c)
		rows, err := tx.Query(ctx, `SELECT id FROM companies WHERE closed_at IS NULL ORDER BY id`)
		if err != nil {
			return err
		}
		companies, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return err
	}
	errs := []error{pruned}
	for _, c := range companies {
		if err := EvaluateCompany(ctx, s, c, now); err != nil {
			errs = append(errs, fmt.Errorf("alerts of the company %s: %w", c, err))
		}
	}
	return errors.Join(errs...)
}

type key struct{ computer, kind, subject string }

// EvaluateCompany evaluates the company's alerts now, by its settings: an alert opens for each condition without one
// open, an open alert ends when its condition is gone (not when the newest report doesn't tell, Known), its kind is
// turned off or its computer removed, and each run that failed since the company's alerts are evaluated gets its
// alert, ended at once; each start and end an event; the networks' alike (networkAlerts). Ended alerts older than the company's period go
// (retention.Keeper). One server evaluates a company at a time. A computer whose alerts the database refuses (its
// report's doing) is left out, the others' kept: its error is returned, naming it.
func EvaluateCompany(ctx context.Context, s *store.Store, companyID string, now time.Time) error {
	var failed []error
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		failed = nil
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

		// What is wrong now (a computer's last contact counted from the company's opening again after a closing, if
		// later: refused while closed, it comes back within minutes; v1.3, requirement 26c)
		want := map[key]Condition{}
		facts := map[string]Facts{}
		names := map[string]string{}
		rows, err := tx.Query(ctx, `
			SELECT c.id, c.name, greatest(coalesce(c.last_contact, c.enrolled_at), (SELECT co.reopened_at FROM companies co WHERE co.id = c.company_id)),
			       i.computer_id IS NOT NULL, i.now->>'last_boot',
			       i.inventory->'defender', i.now->'defender', i.now->'disks', i.inventory->'updates',
			       i.inventory->'physical_disks', i.now->'physical_disks', i.now->'battery', i.inventory->'activation',
			       i.inventory->'certificates',
			       greatest(i.first_at, (SELECT max(ch.at) FROM inventory_changes ch
			                             WHERE ch.computer_id = c.id AND ch.company_id = c.company_id
			                               AND (ch.path = '{updates,reboot_pending}' OR ch.path = '{}'))),
			       (SELECT r.warranty_until::timestamp AT TIME ZONE 'UTC' FROM records r WHERE r.computer_id = c.id AND r.company_id = c.company_id),
			       CASE WHEN jsonb_typeof(i.inventory->'local_accounts') = 'object' THEN '{}'::jsonb END,
			       (SELECT jsonb_object_agg(a.key, greatest(i.first_at, (SELECT max(ch.at) FROM inventory_changes ch
			                                   WHERE ch.computer_id = c.id AND ch.company_id = c.company_id
			                                     AND ch.path IN (ARRAY['local_accounts', a.key, 'password_required'],
			                                                     ARRAY['local_accounts', a.key, 'enabled'],
			                                                     ARRAY['local_accounts', a.key, 'employee']))))
			        FROM jsonb_each(CASE WHEN jsonb_typeof(i.inventory->'local_accounts') = 'object' THEN i.inventory->'local_accounts'
			                             ELSE '{}'::jsonb END) a
			        WHERE jsonb_typeof(a.value) = 'object' AND jsonb_typeof(a.value->'employee') = 'string'
			          AND coalesce(a.value->>'source', '') IN ('', 'Local')
			          AND a.value->'enabled' = 'true'::jsonb AND a.value->'password_required' = 'false'::jsonb)
			FROM computers c LEFT JOIN inventories i ON i.computer_id = c.id AND i.company_id = c.company_id
			WHERE c.company_id = $1 AND c.reset_at IS NULL`, companyID) // one being reset has none (v1.3, 31): reset, it comes back as a new one
		if err != nil {
			return err
		}
		for rows.Next() {
			var f Facts
			var name string
			var reported bool
			var lastBoot *string
			var def, defNow, disks, updates, pd, pdNow, bat, act, certs []byte
			var pending *time.Time
			var accounts, passwords []byte
			if err := rows.Scan(&f.Computer, &name, &f.LastContact, &reported, &lastBoot, &def, &defNow, &disks, &updates, &pd, &pdNow,
				&bat, &act, &certs, &pending, &f.WarrantyUntil, &accounts, &passwords); err != nil {
				rows.Close()
				return err
			}
			if reported {
				f.Inventory = map[string]any{"defender": object(def), "updates": object(updates), "physical_disks": object(pd),
					"activation": object(act), "certificates": object(certs)}
				if accounts != nil { // only that it is there (Known): its accounts are in PasswordSince
					f.Inventory["local_accounts"] = map[string]any{}
				}
				var since map[string]time.Time
				if passwords != nil && json.Unmarshal(passwords, &since) == nil {
					f.PasswordSince = since
				}
				f.Now = map[string]any{"defender": object(defNow), "disks": object(disks), "physical_disks": object(pdNow),
					"battery": object(bat)}
				if lastBoot != nil {
					f.Now["last_boot"] = *lastBoot
				}
			}
			if pending != nil {
				f.PendingSince = *pending
			}
			facts[f.Computer], names[f.Computer] = f, name
			for _, c := range Conditions(set, f, now) {
				want[key{f.Computer, c.Kind, same(c.Kind, c.Subject)}] = c
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		// The open alerts: those whose condition is gone end, those the report doesn't tell of stay
		open := map[key]bool{}
		gone := map[string][]int64{} // by computer ("" those of computers removed)
		rows, err = tx.Query(ctx, `SELECT id, coalesce(computer_id, ''), kind, subject FROM alerts
		                           WHERE company_id = $1 AND ended_at IS NULL AND kind <> ALL($2) AND kind <> ALL($3)`,
			companyID, pointKinds, NetworkKinds)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			var k key
			var subject string
			if err := rows.Scan(&id, &k.computer, &k.kind, &subject); err != nil {
				rows.Close()
				return err
			}
			k.subject = same(k.kind, subject)
			_, wanted := want[k]
			f, there := facts[k.computer]
			if wanted || there && set.On(k.kind) && !Known(f, k.kind, subject) {
				open[k] = true
			} else {
				gone[k.computer] = append(gone[k.computer], id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		// The new ones start, in a steady order
		starts := map[string][]key{}
		for k := range want {
			if !open[k] {
				starts[k.computer] = append(starts[k.computer], k)
			}
		}

		// The computers' ends and starts in one savepoint; when the database refuses something, again computer by
		// computer, each in a savepoint of its own: what one computer's data makes it refuse leaves out that computer
		// (named in the error), not the whole company's turn. (A savepoint each always would be a subtransaction
		// each: past 64 in a transaction, PostgreSQL's other sessions slow down.)
		changed := map[string]bool{}
		for c := range gone {
			changed[c] = true
		}
		for c := range starts {
			changed[c] = true
		}
		write := func(tx pgx.Tx, computer string) error {
			ks := starts[computer]
			slices.SortFunc(ks, func(a, b key) int {
				return cmp.Or(slices.Index(Kinds, a.kind)-slices.Index(Kinds, b.kind), strings.Compare(a.subject, b.subject))
			})
			if len(gone[computer]) > 0 {
				if _, err := tx.Exec(ctx, `
						WITH e AS (UPDATE alerts SET ended_at = $2 WHERE company_id = $1 AND id = ANY($3) AND ended_at IS NULL RETURNING id)
						INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, true, $2 FROM e ORDER BY id`,
					companyID, now, gone[computer]); err != nil {
					return err
				}
			}
			for _, k := range ks {
				c := want[k]
				if _, err := tx.Exec(ctx, `
						WITH a AS (INSERT INTO alerts (company_id, computer_id, computer_name, kind, subject, detail, started_at)
						           VALUES ($1, $2, $3, $4, $5, $6, $7)
						           ON CONFLICT (company_id, computer_id, kind, subject) WHERE ended_at IS NULL DO NOTHING RETURNING id)
						INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, $7 FROM a`,
					companyID, k.computer, names[k.computer], c.Kind, c.Subject, c.Detail, now); err != nil {
					return err
				}
			}
			return nil
		}
		computers := slices.Sorted(maps.Keys(changed))
		if err := pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) error {
			for _, computer := range computers {
				if err := write(tx, computer); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			if ctx.Err() != nil {
				return err
			}
			for _, computer := range computers {
				if err := pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) error { return write(tx, computer) }); err != nil {
					if ctx.Err() != nil {
						return err
					}
					failed = append(failed, fmt.Errorf("the computer %s left out: %w", cmp.Or(computer, "(removed)"), err))
				}
			}
		}

		// The runs that failed or were refused since the alerts are evaluated, within RunsWithin, each once (and the
		// networks' alerts that end as they start, alike)
		from := now.Add(-RunsWithin)
		if since.After(from) {
			from = since
		}

		// The networks' (v1.4, part 38d), in a savepoint of their own: refused, the computers' are kept
		if err := pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) error { return networkAlerts(ctx, tx, set, companyID, from, now) }); err != nil {
			if ctx.Err() != nil {
				return err
			}
			failed = append(failed, fmt.Errorf("the networks' alerts left out: %w", err))
		}
		// (a run failed with a reason and an exit code: a reset's done, found not to have reset its computer; v1.3, 31)
		const why = `CASE WHEN r.status = 'failed' AND r.reason <> '' THEN left(r.reason, 200) WHEN r.exit_code IS NOT NULL THEN 'exit ' || r.exit_code
		                  WHEN r.reason <> '' THEN left(r.reason, 200) ELSE r.status END`
		if set.On(Job) {
			if _, err := tx.Exec(ctx, `
				WITH a AS (INSERT INTO alerts (company_id, computer_id, computer_name, kind, subject, detail, started_at, ended_at)
				           SELECT r.company_id, r.computer_id, c.name, 'job', r.job, `+why+`, r.ended_at, r.ended_at
				           FROM job_runs r JOIN computers c ON c.id = r.computer_id
				           WHERE r.company_id = $1 AND r.status IN ('failed', 'refused') AND r.ended_at >= $2
				             AND NOT EXISTS (SELECT 1 FROM alerts x WHERE x.company_id = r.company_id AND x.computer_id = r.computer_id
				                                                     AND x.kind = 'job' AND x.subject = r.job)
				           ORDER BY r.ended_at, r.seq
				           RETURNING id)
				INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, $3 FROM a ORDER BY id`,
				companyID, from, now); err != nil {
				return err
			}
		}
		if set.On(Action) {
			if _, err := tx.Exec(ctx, `
				WITH a AS (INSERT INTO alerts (company_id, computer_id, computer_name, kind, subject, detail, started_at, ended_at)
				           SELECT r.company_id, r.computer_id, c.name, 'action', r.id, r.action || ': ' || `+why+`, r.ended_at, r.ended_at
				           FROM action_runs r JOIN computers c ON c.id = r.computer_id
				           WHERE r.company_id = $1 AND r.status IN ('failed', 'refused') AND r.ended_at >= $2
				             AND NOT EXISTS (SELECT 1 FROM alerts x WHERE x.company_id = r.company_id AND x.computer_id = r.computer_id
				                                                     AND x.kind = 'action' AND x.subject = r.id)
				           ORDER BY r.ended_at, r.seq
				           RETURNING id)
				INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, $3 FROM a ORDER BY id`,
				companyID, from, now); err != nil {
				return err
			}
		}

		return eventAlerts(ctx, tx, set, companyID, from, now)
	})
	if err != nil {
		return err
	}
	return errors.Join(failed...)
}

// Loop evaluates the alerts every so often until ctx ends, then sends the events (send: nil for none); what failed is
// tried again at the next turn.
func Loop(ctx context.Context, s *store.Store, every time.Duration, now func() time.Time, send *Sender, log *slog.Logger) {
	for {
		if err := Evaluate(ctx, s, now()); err != nil && ctx.Err() == nil {
			log.Warn("the alerts couldn't be evaluated", "err", err)
		}
		if send != nil {
			if err := send.Send(ctx, now()); err != nil && ctx.Err() == nil {
				log.Warn("the alerts couldn't all be sent", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// pointKinds are the kinds of alerts that end as they start: a run, an event.
var pointKinds = []string{Job, Action, Admins, SignIns, LogCleared, Threat, Refused, Service, USB, Program}

// eventAlerts adds the alerts of the security events the server took since from (v1.2, requirement 29), of the
// kinds on, each once, of the computers still there: one for each change of the local Administrators, log cleared,
// new service and USB drive (its subject the event's; its detail its fields, tab-separated: no field has a tab,
// agentproto.CheckEvent; a field missing empty, an action not one known "changed": the computer's words never make
// the company's evaluation fail); one for each hour (of the events' own times, UTC) of a computer in which more than
// SignInsOver failed sign-ins were within SignInsWithin, its detail how many that hour has; and one for each program
// the inventory found added since from (its detail its name and version, and a user's profile). A change of the
// Administrators or a log cleared dropped over a computer's limit an hour (or unreadable) is an alert of its kind too,
// its subject dropped:hour, its detail how many. The counts of an hour's alert follow the hour's as it grows (no new
// alert: its e-mail says the count then). Each starts when its event was (at most when the server took it) and ends
// when the server took it: an event a computer gave late is no older alert, removed past its company's period and
// found again.
func eventAlerts(ctx context.Context, tx pgx.Tx, set Settings, companyID string, from, now time.Time) error {
	insert := func(kind string, grows bool, query string, args ...any) error {
		if !set.On(kind) {
			return nil
		}
		update := ""
		if grows { // the count of an alert there already, as it is now
			update = `u AS (UPDATE alerts x SET detail = n.detail FROM n
			                WHERE x.company_id = $1 AND x.computer_id = n.computer_id AND x.kind = '` + kind + `' AND x.subject = n.subject
			                  AND x.detail <> n.detail),`
		}
		_, err := tx.Exec(ctx, `
			WITH n AS (`+query+`), `+update+`
			     a AS (INSERT INTO alerts (company_id, computer_id, computer_name, kind, subject, detail, started_at, ended_at)
			           SELECT $1, n.computer_id, c.name, '`+kind+`', n.subject, n.detail, least(n.at, n.taken), n.taken
			           FROM n JOIN computers c ON c.id = n.computer_id AND c.company_id = $1
			           WHERE NOT EXISTS (SELECT 1 FROM alerts x WHERE x.company_id = $1 AND x.computer_id = n.computer_id
			                                                     AND x.kind = '`+kind+`' AND x.subject = n.subject)
			           ORDER BY n.taken, n.subject
			           RETURNING id)
			INSERT INTO alert_events (company_id, alert_id, ended, at) SELECT $1, id, false, $3 FROM a ORDER BY id`,
			append([]any{companyID, from, now}, args...)...)
		return err
	}
	const tab = `|| chr(9) ||`
	field := func(name string) string { return `coalesce(e.fields->>'` + name + `', '')` }
	for _, k := range []struct{ kind, subject, detail string }{
		{Admins, `CASE e.fields->>'action' WHEN 'added' THEN 'added' WHEN 'removed' THEN 'removed' ELSE 'changed' END || ':' || e.seq`,
			field("member") + tab + field("by")},
		{LogCleared, `e.seq::text`, field("log") + tab + field("by")},
		{Service, `e.seq::text`, field("name") + tab + field("program")},
		{USB, `e.seq::text`, `trim(` + field("maker") + ` || ' ' || ` + field("model") + `) ` + tab + field("serial")},
	} {
		// The alert's kind is its event's (agentproto.EventAdmins, ...)
		if err := insert(k.kind, false, `SELECT e.computer_id, `+k.subject+` AS subject, `+k.detail+` AS detail, e.at, e.received_at AS taken
		                                 FROM security_events e WHERE e.company_id = $1 AND e.kind = $4 AND e.received_at >= $2`, k.kind); err != nil {
			return err
		}
	}
	// Defender's detection (v1.3): one alert for a detection, its 1116 and 1117 sharing its id (taken together, or
	// one after the other), its detail the threat and the path
	if err := insert(Threat, false, `SELECT DISTINCT ON (e.computer_id, subject) e.computer_id,
	                                        'detection:' || coalesce(nullif(e.fields->>'detection', ''), e.seq::text) AS subject,
	                                        `+field("threat")+tab+field("path")+` AS detail, e.at, e.received_at AS taken
	                                 FROM security_events e WHERE e.company_id = $1 AND e.kind = 'threat' AND e.received_at >= $2
	                                 ORDER BY e.computer_id, subject, e.at`); err != nil {
		return err
	}
	// A signed statement the agent refused (v1.3), of what has no run of its own (decided 2026-12-12: a refused job
	// keeps its own alert): its detail what and why
	if err := insert(Refused, false, `SELECT e.computer_id, e.seq::text AS subject, `+field("what")+tab+field("why")+` AS detail, e.at,
	                                         e.received_at AS taken
	                                  FROM security_events e WHERE e.company_id = $1 AND e.kind = 'refused' AND e.received_at >= $2
	                                    AND e.fields->>'what' IN ('admins', 'state', 'mark', 'stop', 'statement')`); err != nil {
		return err
	}
	// A change of the local Administrators, a log cleared, a detection or a refusal that wasn't kept: over a computer's
	// limit an hour (a flood of failed sign-ins before it, an attacker's way to hide one) or unreadable: an alert of its
	// kind for each hour with some (the hours the server counted them since from), how many
	for _, kind := range []string{Admins, LogCleared, Threat, Refused} {
		if err := insert(kind, true, `SELECT d.computer_id, 'dropped:' || to_char(d.hour AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24') AS subject,
		                              d.count::text AS detail, d.hour AS at, d.hour AS taken
		                              FROM security_event_drops d WHERE d.company_id = $1 AND d.kind = $4 AND d.hour >= date_trunc('hour', $2::timestamptz)`,
			kind); err != nil {
			return err
		}
	}
	// Failed sign-ins: each taken since from counts those of its computer within SignInsWithin before it (by the index
	// of their kind and times: an event dated long past costs no more); a burst's hour once, at its first event over
	// the threshold the server took since from
	if err := insert(SignIns, true, `
		WITH w AS (SELECT e.computer_id, e.at, e.received_at,
		                  (SELECT count(*) FROM security_events x WHERE x.company_id = $1 AND x.kind = 'signin_failed'
		                     AND x.computer_id = e.computer_id AND x.at BETWEEN e.at - $4::interval AND e.at) AS n
		           FROM security_events e WHERE e.company_id = $1 AND e.kind = 'signin_failed' AND e.received_at >= $2),
		     b AS (SELECT DISTINCT ON (computer_id, date_trunc('hour', at AT TIME ZONE 'UTC')) computer_id, at, received_at,
		                  date_trunc('hour', at AT TIME ZONE 'UTC') AS hour
		           FROM w WHERE n > $5
		           ORDER BY computer_id, date_trunc('hour', at AT TIME ZONE 'UTC'), at)
		SELECT b.computer_id, to_char(b.hour, 'YYYY-MM-DD"T"HH24') AS subject,
		       (SELECT count(*) FROM security_events e WHERE e.company_id = $1 AND e.computer_id = b.computer_id AND e.kind = 'signin_failed'
		          AND e.at >= b.hour AT TIME ZONE 'UTC' AND e.at < (b.hour + interval '1 hour') AT TIME ZONE 'UTC')::text AS detail,
		       b.at, b.received_at AS taken
		FROM b`, SignInsWithin, SignInsOver); err != nil {
		return err
	}
	// The programs the inventory found added, the computer's or a user's (lib\Inventory.ps1: { name: { version,
	// publisher } }, each with its version, null when it has none): its version's leaf added. A user's first sign-in
	// since the agent came lists their programs so; a report with more changes than kept each ("many") lists none.
	return insert(Program, false, `
		SELECT i.computer_id, i.id::text AS subject,
		       i.path[cardinality(i.path) - 1] || coalesce(' ' || (i.new #>> '{}'), '') ||
		       CASE WHEN i.path[1] = 'user_programs' THEN ' (' || i.path[2] || ')' ELSE '' END AS detail, i.at, i.at AS taken
		FROM inventory_changes i
		WHERE i.company_id = $1 AND i.kind = 'added' AND i.at >= $2 AND i.path[cardinality(i.path)] = 'version'
		  AND (i.path[1] = 'programs' AND cardinality(i.path) = 3 OR i.path[1] = 'user_programs' AND cardinality(i.path) = 4)`)
}
