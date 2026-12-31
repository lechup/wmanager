package activity

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// The sums of a unit's or a site's computers in the panel (v1.5, part 44c-4b-1; docs/server.md, "Statistics of the
// computers' use"): the days people spent on them in a period summed with no names, and their power. Their computers
// are the unit's or the site's as they are now (decided 2026-12-31), the panel's to give, as are the rights. Each
// opening of a sum is one entry in the audit log naming everyone in it (decided 2026-12-31: a sum of many people less
// another, of another period or place, may be one person's days, so no sum is no one's). Past the days kept, a unit's
// or a site's sums of each day of at least SumPeople people are kept with no names (part 44c-4b-2, kept.go), read
// with the days still kept in a period up to SumsBack dates back; no entry for them, whose they were not kept.

// The bounds of the sums: SumRows of each list shown (the most first), from each person's day's first SumDayRows
// (kept the most first, Take), read in SumRead at most; MaxBytes the most bytes a network's sum shows (a larger one
// shown as it, never past an int64).
const (
	MaxBytes   = int64(1<<63 - 1)
	SumRows    = 20
	SumDayRows = 20
	SumRead    = "15s"
)

// Summed is a unit's or a site's sums in a period: how many people and computers have days, the days, the active time
// and its hours, the time not gathered; the programs in the foreground (the rest of the active time their others),
// the programs started, the prints, the network (their most only: the rest isn't read); and the computers' power.
// People, Computers and Days are the days still kept's (the people named), the rest with those of the sums kept
// (Kept). A day's sum kept is one (its Kept none).
type Summed struct {
	People          int                          `json:"people"`
	Computers       int                          `json:"computers"`
	Days            int                          `json:"days"`
	ActiveMs        int64                        `json:"active_ms"`
	NotGatheredMs   int64                        `json:"not_gathered_ms"`
	HoursMs         [24]int64                    `json:"hours_ms"`
	Programs        []agentproto.ActivityProgram `json:"programs"`
	OtherProgramsMs int64                        `json:"other_programs_ms"`
	Started         []agentproto.ActivityStarted `json:"started"`
	Prints          []agentproto.ActivityPrints  `json:"prints"`
	Network         []agentproto.ActivityNetwork `json:"network"`
	PowerDays       int                          `json:"power_days"`
	Power           agentproto.ActivityPower     `json:"power"`
	Kept            Kept                         `json:"-"`
}

// Kept is the dates of a period read from the sums kept: how many, the most people of one, and the people's days;
// and how many not read, a computer of theirs not the viewer's now.
type Kept struct {
	Dates, MostPeople, Days, Hidden int
}

// Place is a unit or a site whose sums are read: its kind ("unit" or "site"), its id (a unit: its group's name as the
// state first names it; a site: the site's id) and name, and its computers now (those listed).
type Place struct {
	Kind, ID, Name string
	Computers      []string
}

// Key is how a place's sums kept are found: a unit's by its name in lower case (its group's in any case), a site's by
// its id.
func (pl Place) Key() string {
	if pl.Kind == "unit" {
		return strings.ToLower(pl.ID)
	}
	return pl.ID
}

// PlacesOf is Places in the server's own transaction (the account's right checked).
func PlacesOf(ctx context.Context, s *store.Store, companyID string, st *verify.State) (units, sites []Place, err error) {
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		units, sites, err = Places(ctx, tx, companyID, st)
		return err
	})
	return units, sites, err
}

// Places are the company's units and sites as they are now, each with its computers listed, by name: the units the
// groups of the state's computers (st; nil: none), in any case; the sites the records', with the computers their
// records name. One with no computer listed is none.
func Places(ctx context.Context, tx pgx.Tx, companyID string, st *verify.State) (units, sites []Place, err error) {
	listed := map[string]bool{}
	rows, err := tx.Query(ctx, `SELECT id FROM computers WHERE company_id = $1`, companyID)
	if err != nil {
		return nil, nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, nil, err
	}
	for _, id := range ids {
		listed[id] = true
	}
	if st != nil {
		byGroup, names := map[string][]string{}, map[string]string{}
		var order []string
		for _, pc := range st.Computers {
			if !listed[pc.ID] {
				continue
			}
			for _, g := range st.ViewOf(pc.ID).Groups {
				k := strings.ToLower(g)
				if _, ok := names[k]; !ok {
					names[k] = g
					order = append(order, k)
				}
				if !slices.Contains(byGroup[k], pc.ID) {
					byGroup[k] = append(byGroup[k], pc.ID)
				}
			}
		}
		for _, k := range order {
			units = append(units, Place{Kind: "unit", ID: names[k], Name: names[k], Computers: byGroup[k]})
		}
	}
	rows, err = tx.Query(ctx, `SELECT s.id::text, s.name, r.computer_id FROM sites s JOIN records r ON r.site_id = s.id AND r.company_id = s.company_id
	                           WHERE s.company_id = $1 AND r.computer_id IS NOT NULL ORDER BY 1, 3`, companyID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, pc string
		if err := rows.Scan(&id, &name, &pc); err != nil {
			return nil, nil, err
		}
		if !listed[pc] {
			continue
		}
		if n := len(sites); n == 0 || sites[n-1].ID != id {
			sites = append(sites, Place{Kind: "site", ID: id, Name: name})
		}
		sites[len(sites)-1].Computers = append(sites[len(sites)-1].Computers, pc)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	byName := func(a, b Place) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.ID, b.ID))
	}
	slices.SortFunc(units, byName)
	slices.SortFunc(sites, byName)
	return units, sites, nil
}

// elements is a day's list's first SumDayRows (a jsonb array's, none when it isn't one), as x(v, ord).
func elements(member string) string {
	return `CROSS JOIN LATERAL ` + arrayOf(member) + ` WITH ORDINALITY AS x(v, ord)`
}

// Sum reads a unit's or a site's sums in the period (its computers none: nothing): the days still kept on its
// computers summed, and their power, with its sums kept of the period's earlier dates whose every computer is the
// viewer's now (viewable, the ids; nil: all, an administrator's) (Kept); and keeps one entry in the company's audit log
// naming everyone in the days still kept, in the same transaction (activity.view: who, whose ids, the period, where,
// e.g. {"unit": "Office"}, and the page, the place's kind); none for no one.
func Sum(ctx context.Context, s *store.Store, accountID, companyID string, pl Place, p Period, viewable []string) (Summed, error) {
	var v Summed
	if len(pl.Computers) == 0 {
		return v, nil
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '`+SumRead+`'`); err != nil {
			return err
		}
		var people []string
		var err error
		if v, people, _, err = sumDays(ctx, tx, companyID, pl.Computers, p.From, p.To, MergeRows); err != nil {
			return err
		}
		if err := v.keptOf(ctx, tx, companyID, pl, p, viewable); err != nil {
			return err
		}
		v.top()
		if len(people) == 0 {
			return nil
		}
		// One entry naming them all
		details := map[string]any{"employees": people, "from": p.From, "to": p.To, "page": pl.Kind, pl.Kind: pl.ID}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "activity.view", details)
		return err
	})
	if err != nil {
		return Summed{}, err
	}
	return v, nil
}

// sumDays sums the days still kept on the computers from to to, each list's most limit, and their power; with the
// ids of the people (with no dashes, the order of the text), and how many of them have active time (read together).
func sumDays(ctx context.Context, tx pgx.Tx, companyID string, computers []string, from, to string, limit int) (v Summed, people []string, active int, err error) {
	err = func() error {
		args := []any{companyID, computers, from, to}
		const where = `d.company_id = $1 AND d.computer_id = ANY($2) AND d.day BETWEEN $3::date AND $4::date`
		if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT DISTINCT replace(d.employee_id::text, '-', '') FROM activity_days d WHERE `+where+` ORDER BY 1),
		                                   (SELECT count(DISTINCT d.employee_id) FROM activity_days d WHERE `+where+` AND d.active_ms > 0)`,
			args...).Scan(&people, &active); err != nil {
			return err
		}
		v.People = len(people)
		if v.People == 0 {
			return v.power(ctx, tx, args)
		}
		// The rest of the people read only (READ COMMITTED: a day taken meanwhile of someone else isn't summed unnamed)
		named, in := append(slices.Clone(args), people), where+` AND d.employee_id = ANY($5::uuid[])`
		lists := append(slices.Clone(named), SumDayRows, limit)
		if err := tx.QueryRow(ctx, `SELECT count(*), count(DISTINCT d.computer_id), sum(d.active_ms), sum(d.not_gathered_ms) FROM activity_days d WHERE `+in,
			named...).Scan(&v.Days, &v.Computers, &v.ActiveMs, &v.NotGatheredMs); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT h.i, sum(h.v) FROM activity_days d CROSS JOIN LATERAL unnest(d.hours_ms) WITH ORDINALITY AS h(v, i)
		                            WHERE `+in+` GROUP BY h.i`, named...)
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
		                            FROM activity_days d `+elements("programs")+` WHERE `+in+` AND x.ord <= $6
		                            GROUP BY 1, 2, 3 ORDER BY m DESC, 1, 2, 3 LIMIT $7`, lists, func(r pgx.Rows) error {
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
		                            FROM activity_days d `+elements("started")+` WHERE `+in+` AND x.ord <= $6
		                            GROUP BY 1, 2 ORDER BY m DESC, 1, 2 LIMIT $7`, lists, func(r pgx.Rows) error {
			var x agentproto.ActivityStarted
			err := r.Scan(&x.Program, &x.Windows, &x.Count)
			v.Started = append(v.Started, x)
			return err
		}); err != nil {
			return err
		}
		if err := collect(ctx, tx, `SELECT coalesce(x.v->>'printer', ''), sum(coalesce((x.v->>'jobs')::bigint, 0)), sum(coalesce((x.v->>'pages')::bigint, 0)) AS m
		                            FROM activity_days d `+elements("prints")+` WHERE `+in+` AND x.ord <= $6
		                            GROUP BY 1 ORDER BY m DESC, 1 LIMIT $7`, lists, func(r pgx.Rows) error {
			var x agentproto.ActivityPrints
			err := r.Scan(&x.Printer, &x.Jobs, &x.Pages)
			v.Prints = append(v.Prints, x)
			return err
		}); err != nil {
			return err
		}
		if err := collect(ctx, tx, `SELECT max(coalesce(x.v->>'program', '')), least(sum(coalesce((x.v->>'sent_bytes')::bigint, 0)), $8)::bigint,
		                                   least(sum(coalesce((x.v->>'recv_bytes')::bigint, 0)), $8)::bigint
		                            FROM activity_days d `+elements("network")+` WHERE `+in+` AND x.ord <= $6
		                            GROUP BY lower(coalesce(x.v->>'program', ''))
		                            ORDER BY sum(coalesce((x.v->>'sent_bytes')::bigint, 0)) + sum(coalesce((x.v->>'recv_bytes')::bigint, 0)) DESC, 1 LIMIT $7`,
			append(lists, MaxBytes), func(r pgx.Rows) error {
				var x agentproto.ActivityNetwork
				err := r.Scan(&x.Program, &x.SentBytes, &x.RecvBytes)
				v.Network = append(v.Network, x)
				return err
			}); err != nil {
			return err
		}
		return v.power(ctx, tx, args)
	}()
	return v, people, active, err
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
