package activity

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/verify"
)

// The sums kept past the days (v1.5, part 44c-4b-2; docs/server.md, "Statistics of the computers' use"): before the
// days older than the server keeps go (Prune, in the same transaction of the retention's), each unit's and site's sum
// of each such day of at least SumPeople people with active time is kept with no names (activity_sums), with its
// computers as they are then (decided 2026-12-31); for the company's period (retention: 730 days by default, 90 to
// 1825). A unit's or a site's page reads them with the days still kept in a period up to SumsBack dates back, each
// only when every computer it was summed of is the viewer's now; whose they were isn't kept, so their view is no
// entry. A day older than the server keeps isn't taken again (agentproto.ErrActivityOld; PruneMargin past its date),
// so a day kept stays as it was first kept.

// The bounds: SumPeople the fewest people with active time a day's sum is kept of, SumsBack the most dates back from
// today (today one of them) a unit's or a site's period reaches, MergeRows how many of each list the days still kept
// give a period's sums with sums kept to merge (SumRows shown); PruneMargin how long after a date's turn the days
// before it go (a day taken a moment before, as the date turned, kept or deleted with the others).
const (
	SumPeople   = 5
	SumsBack    = 366
	MergeRows   = 100
	PruneMargin = time.Hour
)

// Keep keeps, in the retention's transaction before Prune at now, each unit's and site's sum of each day Prune
// deletes of at least SumPeople people with active time, of their computers as the state (read by state when there is
// such a day; nil: no units) and the records have them now; how many. A day kept already is left as it is.
func Keep(ctx context.Context, tx pgx.Tx, companyID string, now time.Time, state func() (*verify.State, error)) (int64, error) {
	cut := pruneCut(now)
	var old bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM activity_days WHERE company_id = $1 AND day < $2)`, companyID, cut).Scan(&old); err != nil || !old {
		return 0, err
	}
	var st *verify.State
	if state != nil {
		var err error
		if st, err = state(); err != nil {
			return 0, err
		}
	}
	units, sites, err := Places(ctx, tx, companyID, st)
	if err != nil {
		return 0, err
	}
	var n int64
	for _, pl := range append(units, sites...) {
		type due struct {
			day    string
			people int
		}
		rows, err := tx.Query(ctx, `SELECT day::text, count(DISTINCT employee_id) FILTER (WHERE active_ms > 0) FROM activity_days
		                            WHERE company_id = $1 AND computer_id = ANY($2) AND day < $3
		                            GROUP BY day HAVING count(DISTINCT employee_id) FILTER (WHERE active_ms > 0) >= $4 ORDER BY 1`,
			companyID, pl.Computers, cut, SumPeople)
		if err != nil {
			return n, err
		}
		days, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (due, error) {
			var d due
			err := r.Scan(&d.day, &d.people)
			return d, err
		})
		if err != nil {
			return n, err
		}
		for _, d := range days {
			v, _, err := sumDays(ctx, tx, companyID, pl.Computers, d.day, d.day, SumRows)
			if err != nil {
				return n, err
			}
			if v.People < d.people {
				continue // (an employee deleted meanwhile, their days with them)
			}
			raw, err := json.Marshal(v)
			if err != nil {
				return n, err
			}
			tag, err := tx.Exec(ctx, `INSERT INTO activity_sums (company_id, kind, place, day, people, computers, sums) VALUES ($1, $2, $3, $4, $5, $6, $7)
			                          ON CONFLICT DO NOTHING`, companyID, pl.Kind, pl.Key(), d.day, d.people, pl.Computers, raw)
			if err != nil {
				return n, err
			}
			n += tag.RowsAffected()
		}
	}
	return n, nil
}

// pruneCut is the first date Prune keeps at now (PruneMargin after the date turned).
func pruneCut(now time.Time) string {
	return now.Add(-PruneMargin).UTC().Truncate(24 * time.Hour).Add(-agentproto.ActivityKeep).Format(time.DateOnly)
}

// CheckSums checks a unit's or a site's period at now: dates, From not after To, From not before the back dates
// (today one of them; SumsBack at most), To not after now's tomorrow.
func CheckSums(p Period, now time.Time, back int) bool {
	from, err1 := time.Parse(time.DateOnly, p.From)
	to, err2 := time.Parse(time.DateOnly, p.To)
	today := now.UTC().Truncate(24 * time.Hour)
	back = min(back, SumsBack)
	return err1 == nil && err2 == nil && back > 0 && !from.After(to) &&
		!from.Before(today.AddDate(0, 0, -back+1)) && !to.After(today.AddDate(0, 0, 1))
}

// keptOf adds the place's sums kept of the period's dates whose every computer is the viewer's now (viewable; nil:
// all, an administrator's): their totals, hours and power, each list merged with the days' (whole: top cuts them),
// and counts those not; how many.
func (v *Summed) keptOf(ctx context.Context, tx pgx.Tx, companyID string, pl Place, p Period, viewable []string) error {
	const of = `FROM activity_sums WHERE company_id = $1 AND kind = $2 AND place = $3 AND day BETWEEN $4::date AND $5::date`
	if err := tx.QueryRow(ctx, `SELECT count(*) `+of+` AND $6::text[] IS NOT NULL AND NOT computers <@ $6`,
		companyID, pl.Kind, pl.Key(), p.From, p.To, viewable).Scan(&v.Kept.Hidden); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT people, sums `+of+` AND ($6::text[] IS NULL OR computers <@ $6) ORDER BY day`,
		companyID, pl.Kind, pl.Key(), p.From, p.To, viewable)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var people int
		var raw []byte
		if err := rows.Scan(&people, &raw); err != nil {
			return err
		}
		var k Summed
		if err := json.Unmarshal(raw, &k); err != nil {
			return err
		}
		v.Kept.Dates++
		v.Kept.MostPeople = max(v.Kept.MostPeople, people)
		v.Kept.Days += k.Days
		v.add(k)
	}
	return rows.Err()
}

// top orders each list as the database does, the most first, keeps its SumRows most, and makes the programs' others
// the rest of the active time.
func (v *Summed) top() {
	cut := func(n int) int { return min(n, SumRows) }
	slices.SortFunc(v.Programs, programOrder)
	v.Programs = v.Programs[:cut(len(v.Programs))]
	slices.SortFunc(v.Started, startedOrder)
	v.Started = v.Started[:cut(len(v.Started))]
	slices.SortFunc(v.Prints, printsOrder)
	v.Prints = v.Prints[:cut(len(v.Prints))]
	slices.SortFunc(v.Network, networkOrder)
	v.Network = v.Network[:cut(len(v.Network))]
	v.OtherProgramsMs = v.ActiveMs
	for _, x := range v.Programs {
		v.OtherProgramsMs -= x.Ms
	}
	v.OtherProgramsMs = max(v.OtherProgramsMs, 0)
}

// The lists' orders, the database's: the most first, then by their keys.
func programOrder(a, b agentproto.ActivityProgram) int {
	return cmp.Or(cmp.Compare(b.Ms, a.Ms), cmp.Compare(a.Program, b.Program), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.App, b.App))
}

func startedOrder(a, b agentproto.ActivityStarted) int {
	return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Program, b.Program), cmp.Compare(b2i(a.Windows), b2i(b.Windows)))
}

func printsOrder(a, b agentproto.ActivityPrints) int {
	return cmp.Or(cmp.Compare(b.Pages, a.Pages), cmp.Compare(a.Printer, b.Printer))
}

func networkOrder(a, b agentproto.ActivityNetwork) int {
	return cmp.Or(cmp.Compare(plus(b.SentBytes, b.RecvBytes), plus(a.SentBytes, a.RecvBytes)), cmp.Compare(a.Program, b.Program))
}

// add adds a day's sum kept: its totals, hours and power, each list merged whole (top orders and cuts them; the
// bytes never past MaxBytes).
func (v *Summed) add(k Summed) {
	v.ActiveMs = plus(v.ActiveMs, k.ActiveMs)
	v.NotGatheredMs = plus(v.NotGatheredMs, k.NotGatheredMs)
	for i := range v.HoursMs {
		v.HoursMs[i] = plus(v.HoursMs[i], k.HoursMs[i])
	}
	v.PowerDays += k.PowerDays
	v.Power.Sleeps = plus(v.Power.Sleeps, k.Power.Sleeps)
	v.Power.Hibernations = plus(v.Power.Hibernations, k.Power.Hibernations)
	v.Power.SleptMs = plus(v.Power.SleptMs, k.Power.SleptMs)
	v.Power.OnMainsMs = plus(v.Power.OnMainsMs, k.Power.OnMainsMs)
	v.Power.OnBatteryMs = plus(v.Power.OnBatteryMs, k.Power.OnBatteryMs)

	type program struct{ program, kind, app string }
	v.Programs = merged(v.Programs, k.Programs, func(x agentproto.ActivityProgram) program { return program{x.Program, x.Kind, x.App} },
		func(a *agentproto.ActivityProgram, b agentproto.ActivityProgram) {
			a.Ms, a.Name = plus(a.Ms, b.Ms), max(a.Name, b.Name)
		})
	type started struct {
		program string
		windows bool
	}
	v.Started = merged(v.Started, k.Started, func(x agentproto.ActivityStarted) started { return started{x.Program, x.Windows} },
		func(a *agentproto.ActivityStarted, b agentproto.ActivityStarted) { a.Count = plus(a.Count, b.Count) })
	v.Prints = merged(v.Prints, k.Prints, func(x agentproto.ActivityPrints) string { return x.Printer },
		func(a *agentproto.ActivityPrints, b agentproto.ActivityPrints) {
			a.Jobs, a.Pages = plus(a.Jobs, b.Jobs), plus(a.Pages, b.Pages)
		})
	v.Network = merged(v.Network, k.Network, func(x agentproto.ActivityNetwork) string { return strings.ToLower(x.Program) },
		func(a *agentproto.ActivityNetwork, b agentproto.ActivityNetwork) {
			a.SentBytes, a.RecvBytes, a.Program = plus(a.SentBytes, b.SentBytes), plus(a.RecvBytes, b.RecvBytes), max(a.Program, b.Program)
		})
}

// merged is two lists merged by key (the same key's added by add), whole.
func merged[T any, K comparable](a, b []T, key func(T) K, add func(*T, T)) []T {
	out := slices.Clone(a)
	at := map[K]int{}
	for i, x := range out {
		at[key(x)] = i
	}
	for _, x := range b {
		if i, ok := at[key(x)]; ok {
			add(&out[i], x)
			continue
		}
		at[key(x)] = len(out)
		out = append(out, x)
	}
	return out
}

// plus is a+b, never past MaxBytes (nor below 0: the counts are none less).
func plus(a, b int64) int64 {
	if b > 0 && a > MaxBytes-b {
		return MaxBytes
	}
	return max(a+b, 0)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
