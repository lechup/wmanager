package activity

import (
	"context"
	"encoding/json/v2"
	"maps"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// A computer's statistics in the panel (v1.5, part 44c-4a; docs/server.md, "Statistics of the computers' use"): each
// person's time and programs on it in a period, and its own power (no person's). Each person shown is an entry in
// the company's audit log, as a person's page is (decided 2026-12-31). The rights are the panel's to check.

// The bounds of a computer's page: ComputerPeople people shown at most, the most active first (the rest counted, not
// shown: each one shown is an entry in the audit log), ComputerPrograms programs of each, the most first, from the
// first ComputerDayPrograms of each of their days (kept the most first, Take), the rest of their active time as others
// (a day's programs and others are its active time); ComputerRead the longest its reading takes (a computer giving
// days of many programs makes its page fail, never the server busy).
const (
	ComputerPeople      = 100
	ComputerPrograms    = 5
	ComputerDayPrograms = 10
	ComputerRead        = "15s"
)

// Machine is a computer with days kept: its id, how many people have days on it, its latest date. No time: that is
// its page's, in the audit log.
type Machine struct {
	ID     string
	People int
	Last   string
}

// Machines are the computers given (nil: all the company's) with days kept, by id.
func Machines(ctx context.Context, s *store.Store, companyID string, computers []string) ([]Machine, error) {
	if computers != nil && len(computers) == 0 {
		return nil, nil
	}
	var out []Machine
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT d.computer_id, count(DISTINCT d.employee_id), max(d.day)::text
		                            FROM activity_days d JOIN employees e ON e.id = d.employee_id AND e.company_id = d.company_id
		                            WHERE d.company_id = $1 AND ($2::text[] IS NULL OR d.computer_id = ANY($2))
		                            GROUP BY d.computer_id ORDER BY d.computer_id`, companyID, computers)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m Machine
			if err := rows.Scan(&m.ID, &m.People, &m.Last); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

// User is a person's time on a computer in a period: their id (32 hex), name, days, active time, time not gathered,
// their ComputerPrograms programs in the foreground the most first, and the rest of their active time.
type User struct {
	ID, Name        string
	Days            int
	ActiveMs        int64
	NotGatheredMs   int64
	Programs        []agentproto.ActivityProgram
	OtherProgramsMs int64
}

// PowerDay is a computer's own day: its date and power.
type PowerDay struct {
	Date  string
	Power agentproto.ActivityPower
}

// ComputerViewed is a computer's page as read: the people shown, how many more have days on it in the period (not
// shown), its power's days, the newest first.
type ComputerViewed struct {
	Users []User
	More  int
	Power []PowerDay
}

// arrayOf is a jsonb array of a day's sums, none when it isn't one.
func arrayOf(member string) string {
	return `jsonb_array_elements(CASE jsonb_typeof(d.sums->'` + member + `') WHEN 'array' THEN d.sums->'` + member + `' ELSE '[]'::jsonb END)`
}

// ViewComputer reads a computer's days in the period: each person's time and programs on it (summed by the database,
// within the bounds above), and its own power; and keeps an entry in the company's audit log for each person shown,
// in the same transaction (activity.view: who, whose, the period, the computer, the page), as a person's page does.
func ViewComputer(ctx context.Context, s *store.Store, accountID, companyID, computerID string, p Period) (ComputerViewed, error) {
	var v ComputerViewed
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '`+ComputerRead+`'`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT replace(e.id::text, '-', ''), e.name, count(*), sum(d.active_ms), sum(d.not_gathered_ms), count(*) OVER ()
		                            FROM activity_days d JOIN employees e ON e.id = d.employee_id AND e.company_id = d.company_id
		                            WHERE d.company_id = $1 AND d.computer_id = $2 AND d.day BETWEEN $3::date AND $4::date
		                            GROUP BY e.id, e.name ORDER BY sum(d.active_ms) DESC, e.name, e.id LIMIT $5`,
			companyID, computerID, p.From, p.To, ComputerPeople)
		if err != nil {
			return err
		}
		index := map[string]int{}
		for rows.Next() {
			var u User
			var all int
			if err := rows.Scan(&u.ID, &u.Name, &u.Days, &u.ActiveMs, &u.NotGatheredMs, &all); err != nil {
				rows.Close()
				return err
			}
			v.More = all - ComputerPeople
			index[u.ID] = len(v.Users)
			v.Users = append(v.Users, u)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		v.More = max(v.More, 0)
		if len(v.Users) == 0 {
			return v.power(ctx, tx, companyID, computerID, p)
		}
		// Each person's programs, summed by the database from each day's first ones: the first ComputerPrograms
		rows, err = tx.Query(ctx, `WITH p AS (SELECT replace(d.employee_id::text, '-', '') AS employee, coalesce(x.v->>'program', '') AS program,
		                                             coalesce(x.v->>'kind', '') AS kind, coalesce(x.v->>'app', '') AS app, max(coalesce(x.v->>'name', '')) AS name,
		                                             sum(coalesce((x.v->>'ms')::bigint, 0)) AS ms
		                                      FROM activity_days d CROSS JOIN LATERAL `+arrayOf("programs")+` WITH ORDINALITY AS x(v, ord)
		                                      WHERE d.company_id = $1 AND d.computer_id = $2 AND d.day BETWEEN $3::date AND $4::date
		                                        AND d.employee_id = ANY($5::uuid[]) AND x.ord <= $7
		                                      GROUP BY 1, 2, 3, 4),
		                                r AS (SELECT *, row_number() OVER (PARTITION BY employee ORDER BY ms DESC, program, kind, app) AS n FROM p)
		                           SELECT employee, program, kind, app, name, ms FROM r WHERE n <= $6 ORDER BY employee, n`,
			companyID, computerID, p.From, p.To, slices.Sorted(maps.Keys(index)), ComputerPrograms, ComputerDayPrograms)
		if err != nil {
			return err
		}
		for rows.Next() {
			var employee string
			var x agentproto.ActivityProgram
			if err := rows.Scan(&employee, &x.Program, &x.Kind, &x.App, &x.Name, &x.Ms); err != nil {
				rows.Close()
				return err
			}
			u := &v.Users[index[employee]]
			u.Programs = append(u.Programs, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range v.Users {
			u := &v.Users[i]
			u.OtherProgramsMs = u.ActiveMs
			for _, x := range u.Programs {
				u.OtherProgramsMs -= x.Ms
			}
			u.OtherProgramsMs = max(u.OtherProgramsMs, 0)
		}
		if err := v.power(ctx, tx, companyID, computerID, p); err != nil {
			return err
		}
		for _, u := range v.Users {
			if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "activity.view",
				map[string]any{"employee": u.ID, "from": p.From, "to": p.To, "computer": computerID, "page": "computer"}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return ComputerViewed{}, err
	}
	return v, nil
}

// power reads the computer's power days in the period, the newest first.
func (v *ComputerViewed) power(ctx context.Context, tx pgx.Tx, companyID, computerID string, p Period) error {
	rows, err := tx.Query(ctx, `SELECT day::text, power::text FROM activity_power
	                            WHERE company_id = $1 AND computer_id = $2 AND day BETWEEN $3::date AND $4::date ORDER BY day DESC`,
		companyID, computerID, p.From, p.To)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var d PowerDay
		var raw string
		if err := rows.Scan(&d.Date, &raw); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &d.Power); err != nil {
			return err
		}
		v.Power = append(v.Power, d)
	}
	return rows.Err()
}

// Battery is a battery as a day's power gives it, with its wear: the share of its design capacity it no longer holds,
// in percent (0 when its full capacity isn't below its design's, or either is unknown).
type Battery struct {
	agentproto.ActivityBattery
	WornPercent int64
}

// Batteries are batteries with their wear.
func Batteries(in []agentproto.ActivityBattery) []Battery {
	out := make([]Battery, 0, len(in))
	for _, b := range in {
		x := Battery{ActivityBattery: b}
		if b.DesignMWh > 0 && b.FullMWh > 0 && b.FullMWh < b.DesignMWh {
			x.WornPercent = (b.DesignMWh - b.FullMWh) * 100 / b.DesignMWh
		}
		out = append(out, x)
	}
	return out
}
