package activity

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// The sums of a unit's or a site's computers in the panel (v1.5, part 44c-4b-1; docs/server.md, "Statistics of the
// computers' use"): the days people spent on them in a period summed with no names, and their power. Their computers
// are the unit's or the site's as they are now (decided 2026-12-31), the panel's to give, as are the rights. A sum of
// fewer than SumPeople people is theirs: each of them an entry in the audit log, as their pages are (decided
// 2026-12-31); one of more, none.

// The bounds of the sums: SumPeople the fewest people a sum is no one's of, SumRows of each list shown (the most
// first), from each person's day's first SumDayRows (kept the most first, Take), read in SumRead at most.
const (
	SumPeople  = 5
	SumRows    = 20
	SumDayRows = 20
	SumRead    = "15s"
)

// Summed is a unit's or a site's sums in a period: how many people and computers have days, the days, the active time
// and its hours, the time not gathered; the programs in the foreground (the rest of the active time their others),
// the programs started, the prints, the network (their most only: the rest isn't read); and the computers' power.
type Summed struct {
	People, Computers, Days int
	ActiveMs, NotGatheredMs int64
	HoursMs                 [24]int64
	Programs                []agentproto.ActivityProgram
	OtherProgramsMs         int64
	Started                 []agentproto.ActivityStarted
	Prints                  []agentproto.ActivityPrints
	Network                 []agentproto.ActivityNetwork
	PowerDays               int
	Power                   agentproto.ActivityPower
	// Audited is a sum of fewer than SumPeople people: each of them an entry
	Audited bool
}

// SiteComputers are the company's sites' computers as their records name them now, by site id.
func SiteComputers(ctx context.Context, s *store.Store, companyID string) (map[string][]string, error) {
	out := map[string][]string{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT site_id::text, computer_id FROM records
		                            WHERE company_id = $1 AND site_id IS NOT NULL AND computer_id IS NOT NULL ORDER BY 1, 2`, companyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var site, pc string
			if err := rows.Scan(&site, &pc); err != nil {
				return err
			}
			out[site] = append(out[site], pc)
		}
		return rows.Err()
	})
	return out, err
}

// elements is a day's list's first SumDayRows (a jsonb array's, none when it isn't one), as x(v, ord).
func elements(member string) string {
	return `CROSS JOIN LATERAL ` + arrayOf(member) + ` WITH ORDINALITY AS x(v, ord)`
}

// Sum reads the days on the computers given (a unit's or a site's, none: nothing) in the period, summed, and their
// power; and, for a sum of fewer than SumPeople people, keeps an entry in the company's audit log for each of them in
// the same transaction (activity.view: who, whose, the period, what: where, e.g. {"unit": "Office"}, and the page).
func Sum(ctx context.Context, s *store.Store, accountID, companyID string, computers []string, p Period, what map[string]any, page string) (Summed, error) {
	var v Summed
	if len(computers) == 0 {
		return v, nil
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '`+SumRead+`'`); err != nil {
			return err
		}
		args := []any{companyID, computers, p.From, p.To, SumDayRows, SumRows}
		const where = `d.company_id = $1 AND d.computer_id = ANY($2) AND d.day BETWEEN $3::date AND $4::date`
		var people []string
		if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT DISTINCT replace(d.employee_id::text, '-', '') FROM activity_days d WHERE `+where+` ORDER BY 1)`,
			args[:4]...).Scan(&people); err != nil {
			return err
		}
		v.People = len(people)
		if v.People == 0 {
			return v.power(ctx, tx, args[:4])
		}
		if err := tx.QueryRow(ctx, `SELECT count(*), count(DISTINCT d.computer_id), sum(d.active_ms), sum(d.not_gathered_ms) FROM activity_days d WHERE `+where,
			args[:4]...).Scan(&v.Days, &v.Computers, &v.ActiveMs, &v.NotGatheredMs); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT h.i, sum(h.v) FROM activity_days d CROSS JOIN LATERAL unnest(d.hours_ms) WITH ORDINALITY AS h(v, i)
		                            WHERE `+where+` GROUP BY h.i`, args[:4]...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var i, ms int64
			if err := rows.Scan(&i, &ms); err != nil {
				rows.Close()
				return err
			}
			if i >= 1 && i <= 24 {
				v.HoursMs[i-1] = ms
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// The lists, summed by the database from each day's first ones, their most
		if err := collect(ctx, tx, `SELECT coalesce(x.v->>'program', ''), coalesce(x.v->>'kind', ''), coalesce(x.v->>'app', ''), max(coalesce(x.v->>'name', '')),
		                                   sum(coalesce((x.v->>'ms')::bigint, 0)) AS m
		                            FROM activity_days d `+elements("programs")+` WHERE `+where+` AND x.ord <= $5
		                            GROUP BY 1, 2, 3 ORDER BY m DESC, 1, 2, 3 LIMIT $6`, args, func(r pgx.Rows) error {
			var x agentproto.ActivityProgram
			err := r.Scan(&x.Program, &x.Kind, &x.App, &x.Name, &x.Ms)
			v.Programs = append(v.Programs, x)
			return err
		}); err != nil {
			return err
		}
		v.OtherProgramsMs = v.ActiveMs
		for _, x := range v.Programs {
			v.OtherProgramsMs -= x.Ms
		}
		v.OtherProgramsMs = max(v.OtherProgramsMs, 0)
		if err := collect(ctx, tx, `SELECT coalesce(x.v->>'program', ''), coalesce((x.v->>'windows')::boolean, false), sum(coalesce((x.v->>'count')::bigint, 0)) AS m
		                            FROM activity_days d `+elements("started")+` WHERE `+where+` AND x.ord <= $5
		                            GROUP BY 1, 2 ORDER BY m DESC, 1, 2 LIMIT $6`, args, func(r pgx.Rows) error {
			var x agentproto.ActivityStarted
			err := r.Scan(&x.Program, &x.Windows, &x.Count)
			v.Started = append(v.Started, x)
			return err
		}); err != nil {
			return err
		}
		if err := collect(ctx, tx, `SELECT coalesce(x.v->>'printer', ''), sum(coalesce((x.v->>'jobs')::bigint, 0)), sum(coalesce((x.v->>'pages')::bigint, 0)) AS m
		                            FROM activity_days d `+elements("prints")+` WHERE `+where+` AND x.ord <= $5
		                            GROUP BY 1 ORDER BY m DESC, 1 LIMIT $6`, args, func(r pgx.Rows) error {
			var x agentproto.ActivityPrints
			err := r.Scan(&x.Printer, &x.Jobs, &x.Pages)
			v.Prints = append(v.Prints, x)
			return err
		}); err != nil {
			return err
		}
		if err := collect(ctx, tx, `SELECT max(coalesce(x.v->>'program', '')), sum(coalesce((x.v->>'sent_bytes')::bigint, 0)),
		                                   sum(coalesce((x.v->>'recv_bytes')::bigint, 0))
		                            FROM activity_days d `+elements("network")+` WHERE `+where+` AND x.ord <= $5
		                            GROUP BY lower(coalesce(x.v->>'program', ''))
		                            ORDER BY sum(coalesce((x.v->>'sent_bytes')::bigint, 0)) + sum(coalesce((x.v->>'recv_bytes')::bigint, 0)) DESC, 1 LIMIT $6`, args, func(r pgx.Rows) error {
			var x agentproto.ActivityNetwork
			err := r.Scan(&x.Program, &x.SentBytes, &x.RecvBytes)
			v.Network = append(v.Network, x)
			return err
		}); err != nil {
			return err
		}
		if err := v.power(ctx, tx, args[:4]); err != nil {
			return err
		}
		// Fewer than SumPeople: theirs, an entry for each
		if v.Audited = v.People < SumPeople; v.Audited {
			for _, employee := range people {
				details := map[string]any{"employee": employee, "from": p.From, "to": p.To, "page": page}
				for k, x := range what {
					details[k] = x
				}
				if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "activity.view", details); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return Summed{}, err
	}
	return v, nil
}

// collect reads a query's rows, each by row.
func collect(ctx context.Context, tx pgx.Tx, sql string, args []any, row func(pgx.Rows) error) error {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// power sums the computers' power days in the period.
func (v *Summed) power(ctx context.Context, tx pgx.Tx, args []any) error {
	return tx.QueryRow(ctx, `SELECT count(*), coalesce(sum(coalesce((power->>'sleeps')::bigint, 0)), 0), coalesce(sum(coalesce((power->>'hibernations')::bigint, 0)), 0),
	                                coalesce(sum(coalesce((power->>'slept_ms')::bigint, 0)), 0), coalesce(sum(coalesce((power->>'on_mains_ms')::bigint, 0)), 0),
	                                coalesce(sum(coalesce((power->>'on_battery_ms')::bigint, 0)), 0)
	                         FROM activity_power WHERE company_id = $1 AND computer_id = ANY($2) AND day BETWEEN $3::date AND $4::date`, args...).
		Scan(&v.PowerDays, &v.Power.Sleeps, &v.Power.Hibernations, &v.Power.SleptMs, &v.Power.OnMainsMs, &v.Power.OnBatteryMs)
}
