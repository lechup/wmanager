package compliance

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/store"
)

// Errors.
var (
	// ErrNotAdmin is an account that isn't one of the company's administrators.
	ErrNotAdmin = chains.ErrNotAdmin
	// ErrNotMember is an account that isn't one of the company's members.
	ErrNotMember = chains.ErrNotMember
)

func role(ctx context.Context, tx pgx.Tx, accountID, companyID string, admin bool) error {
	r, err := chains.Role(ctx, tx, accountID, companyID)
	switch {
	case err != nil:
		return err
	case r == "":
		return ErrNotMember
	case admin && r != "admin":
		return ErrNotAdmin
	}
	return nil
}

func settingsOf(ctx context.Context, tx pgx.Tx, companyID string) (Settings, error) {
	s := Defaults()
	err := tx.QueryRow(ctx, `SELECT checks, signature_days, update_days, contact_days, admins, win10_esu, monthly, set_at
	                         FROM compliance_settings WHERE company_id = $1`, companyID).
		Scan(&s.Checks, &s.SignatureDays, &s.UpdateDays, &s.ContactDays, &s.Admins, &s.Win10ESU, &s.Monthly, &s.SetAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Defaults(), nil
	}
	return s, err
}

// SettingsOf is the company's settings, for one of its members.
func SettingsOf(ctx context.Context, s *store.Store, accountID, companyID string) (Settings, error) {
	var out Settings
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		var err error
		out, err = settingsOf(ctx, tx, companyID)
		return err
	})
	return out, err
}

// SetSettings keeps the company's settings, as one of its administrators asks (another is refused before the
// settings are checked); in the company's audit log, e-mailed to all its administrators when the monthly report is
// turned on (decided 2026-12-29).
func SetSettings(ctx context.Context, s *store.Store, accountID, companyID string, set Settings, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		if err := set.Check(); err != nil {
			return err
		}
		was := Defaults().Monthly // (locked: another save waits, then compares with this)
		if err := tx.QueryRow(ctx, `SELECT monthly FROM compliance_settings WHERE company_id = $1 FOR UPDATE`, companyID).
			Scan(&was); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		notice := ""
		if set.Monthly && !was {
			notice = "compliance.monthly"
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO compliance_settings (company_id, checks, signature_days, update_days, contact_days, admins, win10_esu, monthly, set_at, set_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (company_id) DO UPDATE SET checks = excluded.checks, signature_days = excluded.signature_days,
			  update_days = excluded.update_days, contact_days = excluded.contact_days, admins = excluded.admins,
			  win10_esu = excluded.win10_esu, monthly = excluded.monthly, set_at = excluded.set_at, set_by = excluded.set_by`,
			companyID, set.Checks, set.SignatureDays, set.UpdateDays, set.ContactDays, set.Admins, set.Win10ESU, set.Monthly, now, accountID); err != nil {
			return err
		}
		_, err := audit.AppendNoticed(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "compliance.set",
			map[string]any{"checks": set.Checks, "signature_days": set.SignatureDays, "update_days": set.UpdateDays,
				"contact_days": set.ContactDays, "admins": set.Admins, "win10_esu": set.Win10ESU, "monthly": set.Monthly}, notice)
		return err
	})
}

// Report is a company's compliance report at a time: its settings, the support table's date, each computer's
// results (by name), and each check's counts.
type Report struct {
	At       time.Time
	Settings Settings
	Checked  string // the support table's date
	Rows     []Row
	Summary  []Summary
}

// Row is a computer's results: of each check on, in their order.
type Row struct {
	Computer   string
	Name       string
	ReportedAt *time.Time // its newest inventory (nil: none yet)
	Results    []Result
}

// Summary is a check's counts.
type Summary struct {
	Check             string
	OK, Fail, Unknown int
}

// Of is the company's report now, of the computers listed (nil: all; a person's: those they may see the data of),
// for one of its members.
func Of(ctx context.Context, s *store.Store, accountID, companyID string, computers []string, now time.Time) (Report, error) {
	if computers != nil && len(computers) == 0 {
		set, err := SettingsOf(ctx, s, accountID, companyID)
		return Report{At: now, Checked: Table.Checked, Settings: set, Summary: summarize(set, nil)}, err
	}
	var r Report
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := role(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		var err error
		r, err = of(ctx, tx, companyID, computers, now)
		return err
	})
	return r, err
}

// of is the company's report now, of the computers listed (nil: all), in a transaction that sees its rows.
func of(ctx context.Context, tx pgx.Tx, companyID string, computers []string, now time.Time) (Report, error) {
	r := Report{At: now, Checked: Table.Checked}
	var err error
	if r.Settings, err = settingsOf(ctx, tx, companyID); err != nil {
		return r, err
	}
	held := map[string][]string{}
	rows, err := tx.Query(ctx, `SELECT computer_id, protector FROM bitlocker_keys WHERE company_id = $1 AND computer_id IS NOT NULL`, companyID)
	if err != nil {
		return r, err
	}
	var pc, p string
	// ForEachRow returns the read's error too: a read cut short mustn't read as "no key held"
	if _, err := pgx.ForEachRow(rows, []any{&pc, &p}, func() error {
		held[pc] = append(held[pc], p)
		return nil
	}); err != nil {
		return r, err
	}
	waits := map[string][]inventory.Wait{}
	rows, err = tx.Query(ctx, `SELECT computer_id, update_id, kind, first_seen FROM update_waits WHERE company_id = $1 AND kind = 'security'`, companyID)
	if err != nil {
		return r, err
	}
	ws, err := pgx.CollectRows(rows, pgx.RowToStructByPos[inventory.Wait])
	if err != nil {
		return r, err
	}
	for _, w := range ws {
		waits[w.Computer] = append(waits[w.Computer], w)
	}
	rows, err = tx.Query(ctx, `
		SELECT c.id, c.name, coalesce(c.last_contact, c.enrolled_at), i.reported_at,
		       -- only the parts the checks read (a report may be up to a MB: the programs, the certificates)
		       jsonb_strip_nulls(jsonb_build_object('system', i.inventory->'system', 'security', i.inventory->'security',
		         'bitlocker', i.inventory->'bitlocker', 'defender', i.inventory->'defender', 'local_admins', i.inventory->'local_admins')),
		       jsonb_strip_nulls(jsonb_build_object('defender', i.now->'defender',
		         'updates', CASE WHEN jsonb_typeof(i.now->'updates'->'waiting') = 'object' THEN '{"waiting": {}}'::jsonb END))
		FROM computers c LEFT JOIN inventories i ON i.computer_id = c.id
		WHERE c.company_id = $1 AND ($2::text[] IS NULL OR c.id = ANY($2))`, companyID, computers)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var row Row
		var f Facts
		var inv, nowPart []byte
		if err := rows.Scan(&row.Computer, &row.Name, &f.LastContact, &row.ReportedAt, &inv, &nowPart); err != nil {
			return r, err
		}
		if row.ReportedAt != nil {
			if err := json.Unmarshal(inv, &f.Inventory); err != nil {
				return r, err
			}
			if err := json.Unmarshal(nowPart, &f.Now); err != nil {
				return r, err
			}
		}
		f.KeysHeld, f.Waits = held[row.Computer], waits[row.Computer]
		row.Results = Evaluate(r.Settings, f, Table, now)
		r.Rows = append(r.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return r, err
	}
	slices.SortFunc(r.Rows, func(a, b Row) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Computer, b.Computer)) })
	r.Summary = summarize(r.Settings, r.Rows)
	return r, nil
}

func summarize(set Settings, rows []Row) []Summary {
	var out []Summary
	for _, c := range set.Checks {
		sm := Summary{Check: c}
		for _, row := range rows {
			for _, res := range row.Results {
				if res.Check != c {
					continue
				}
				switch res.Status {
				case OK:
					sm.OK++
				case Fail:
					sm.Fail++
				default:
					sm.Unknown++
				}
			}
		}
		out = append(out, sm)
	}
	return out
}
