package activity

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// The statistics read in the panel (v1.5, part 44c-3; docs/server.md, "Statistics of the computers' use"): the
// people with days kept, and a person's days in a period with their sums. The rights are the panel's to check
// (statements.RightStatistics, the company's administrators): these read the company's rows on the computers given.

// MaxPeriod is the longest period a person's page sums (the days kept).
const MaxPeriod = 90

// ErrNoDays is a person with no day kept on the computers given: not theirs to see (or none).
var ErrNoDays = errors.New("activity: no day of the person on those computers")

// Person is an employee with days kept: their id on the list (32 hex, as the agents give it), name, how many days
// (a computer's and a date's each), the latest date, the active time of them all.
type Person struct {
	ID       string
	Name     string
	Days     int
	Last     string
	ActiveMs int64
}

// People are the company's employees with days kept on the computers given (nil: all the company's), by name.
func People(ctx context.Context, s *store.Store, companyID string, computers []string) ([]Person, error) {
	if computers != nil && len(computers) == 0 {
		return nil, nil
	}
	var out []Person
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT replace(e.id::text, '-', ''), e.name, count(*), max(d.day)::text, sum(d.active_ms)
		                            FROM activity_days d JOIN employees e ON e.id = d.employee_id AND e.company_id = d.company_id
		                            WHERE d.company_id = $1 AND ($2::text[] IS NULL OR d.computer_id = ANY($2))
		                            GROUP BY e.id, e.name ORDER BY e.name, e.id`, companyID, computers)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Person
			if err := rows.Scan(&p.ID, &p.Name, &p.Days, &p.Last, &p.ActiveMs); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// Day is a person's day on a computer as kept: the computer (its name, "" for one no longer the company's), the date,
// its active time, each hour's, the time not gathered, and the rest of its sums.
type Day struct {
	Computer      string
	ComputerName  string
	Date          string
	ActiveMs      int64
	HoursMs       [24]int64
	NotGatheredMs int64
	Sums          Sums
}

// Period is the dates of a person's page, From to To (YYYY-MM-DD, both in), and the one computer it shows ("" all).
type Period struct {
	From, To string
	Computer string
}

// CheckPeriod checks a period at now: dates, From not after To, at most MaxPeriod days, To not after now's tomorrow.
func CheckPeriod(p Period, now time.Time) bool {
	from, err1 := time.Parse(time.DateOnly, p.From)
	to, err2 := time.Parse(time.DateOnly, p.To)
	return err1 == nil && err2 == nil && !from.After(to) && to.Sub(from) < MaxPeriod*24*time.Hour && !to.After(now.UTC().Truncate(24*time.Hour).Add(24*time.Hour))
}

// View reads a person's days in the period on the computers given (nil: all the company's), the newest first, with
// their name; and keeps the view in the company's audit log in the same transaction (activity.view: who, whose, the
// period), so no day is shown without its entry. ErrNoDays when there is no such employee, or, on the computers given
// (not all), the person has no day there at all (the period aside): nothing shown, no entry.
func View(ctx context.Context, s *store.Store, accountID, companyID, employeeID string, computers []string, p Period) (string, []Day, error) {
	if computers != nil && len(computers) == 0 || len(employeeID) != 32 || strings.Trim(employeeID, "0123456789abcdef") != "" {
		return "", nil, ErrNoDays
	}
	var name string
	var days []Day
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var held bool
		if err := tx.QueryRow(ctx, `SELECT e.name, EXISTS (SELECT 1 FROM activity_days d WHERE d.company_id = e.company_id AND d.employee_id = e.id
		                                                  AND ($3::text[] IS NULL OR d.computer_id = ANY($3)))
		                            FROM employees e WHERE e.id = $1::uuid AND e.company_id = $2`, employeeID, companyID, computers).Scan(&name, &held); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNoDays
			}
			return err
		}
		if !held && computers != nil {
			return ErrNoDays
		}
		rows, err := tx.Query(ctx, `SELECT d.computer_id, coalesce(c.name, ''), d.day::text, d.active_ms, d.hours_ms, d.not_gathered_ms, d.sums::text
		                            FROM activity_days d LEFT JOIN computers c ON c.id = d.computer_id AND c.company_id = d.company_id
		                            WHERE d.company_id = $1 AND d.employee_id = $2::uuid AND d.day BETWEEN $3::date AND $4::date
		                              AND ($5::text[] IS NULL OR d.computer_id = ANY($5)) AND ($6 = '' OR d.computer_id = $6)
		                            ORDER BY d.day DESC, c.name, d.computer_id`, companyID, employeeID, p.From, p.To, computers, p.Computer)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Day
			var hours []int64
			var sums string
			if err := rows.Scan(&d.Computer, &d.ComputerName, &d.Date, &d.ActiveMs, &hours, &d.NotGatheredMs, &sums); err != nil {
				return err
			}
			copy(d.HoursMs[:], hours)
			if err := json.Unmarshal([]byte(sums), &d.Sums); err != nil {
				return err
			}
			days = append(days, d)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		details := map[string]any{"employee": employeeID, "from": p.From, "to": p.To}
		if p.Computer != "" {
			details["computer"] = p.Computer
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "activity.view", details)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	return name, days, nil
}

// Totals are a period's days summed: the active time, the time not gathered, each hour's, and each program's,
// browser page title's, program started's, printer's and network's program's, the most first (the others' summed
// last, those the computers summed as others too).
type Totals struct {
	ActiveMs, NotGatheredMs int64
	HoursMs                 [24]int64
	Programs                []agentproto.ActivityProgram
	OtherProgramsMs         int64
	Titles                  []agentproto.ActivityTitle
	OtherTitlesMs           int64
	Started                 []agentproto.ActivityStarted
	OtherStarted            int64
	Prints                  []agentproto.ActivityPrints
	OtherPrints             agentproto.ActivityPrints
	Network                 []agentproto.ActivityNetwork
	OtherNetwork            agentproto.ActivityNetwork
}

// TotalRows is how many of each kind Totals lists; the rest are summed in its others.
const TotalRows = 100

// Total sums days.
func Total(days []Day) Totals {
	var t Totals
	type progKey struct{ program, kind, app string }
	programs, names := map[progKey]int64{}, map[progKey]string{}
	type titleKey struct{ browser, title string }
	titles := map[titleKey]int64{}
	type startKey struct {
		program string
		windows bool
	}
	started := map[startKey]int64{}
	prints := map[string]agentproto.ActivityPrints{}
	network := map[string]agentproto.ActivityNetwork{}
	for _, d := range days {
		t.ActiveMs += d.ActiveMs
		t.NotGatheredMs += d.NotGatheredMs
		for i, h := range d.HoursMs {
			t.HoursMs[i] += h
		}
		for _, p := range d.Sums.Programs {
			k := progKey{p.Program, p.Kind, p.App}
			programs[k] += p.Ms
			if p.Name != "" {
				names[k] = p.Name
			}
		}
		t.OtherProgramsMs += d.Sums.OtherPrograms
		for _, x := range d.Sums.Titles {
			titles[titleKey{x.Browser, x.Title}] += x.Ms
		}
		t.OtherTitlesMs += d.Sums.OtherTitles
		for _, x := range d.Sums.Started {
			started[startKey{x.Program, x.Windows}] += x.Count
		}
		t.OtherStarted += d.Sums.OtherStarted
		for _, x := range d.Sums.Prints {
			p := prints[x.Printer]
			p.Printer, p.Jobs, p.Pages = x.Printer, p.Jobs+x.Jobs, p.Pages+x.Pages
			prints[x.Printer] = p
		}
		t.OtherPrints.Jobs += d.Sums.OtherPrints.Jobs
		t.OtherPrints.Pages += d.Sums.OtherPrints.Pages
		for _, x := range d.Sums.Network {
			n := network[strings.ToLower(x.Program)]
			n.Program, n.SentBytes, n.RecvBytes = x.Program, n.SentBytes+x.SentBytes, n.RecvBytes+x.RecvBytes
			network[strings.ToLower(x.Program)] = n
		}
		t.OtherNetwork.SentBytes += d.Sums.OtherNetwork.SentBytes
		t.OtherNetwork.RecvBytes += d.Sums.OtherNetwork.RecvBytes
	}
	for k, ms := range programs {
		t.Programs = append(t.Programs, agentproto.ActivityProgram{Program: k.program, Name: names[k], Kind: k.kind, App: k.app, Ms: ms})
	}
	slices.SortFunc(t.Programs, func(a, b agentproto.ActivityProgram) int {
		return cmp.Or(cmp.Compare(b.Ms, a.Ms), strings.Compare(a.Program, b.Program), strings.Compare(a.Kind, b.Kind), strings.Compare(a.App, b.App))
	})
	for _, p := range cut(&t.Programs) {
		t.OtherProgramsMs += p.Ms
	}
	for k, ms := range titles {
		t.Titles = append(t.Titles, agentproto.ActivityTitle{Browser: k.browser, Title: k.title, Ms: ms})
	}
	slices.SortFunc(t.Titles, func(a, b agentproto.ActivityTitle) int {
		return cmp.Or(cmp.Compare(b.Ms, a.Ms), strings.Compare(a.Title, b.Title), strings.Compare(a.Browser, b.Browser))
	})
	for _, x := range cut(&t.Titles) {
		t.OtherTitlesMs += x.Ms
	}
	for k, n := range started {
		t.Started = append(t.Started, agentproto.ActivityStarted{Program: k.program, Windows: k.windows, Count: n})
	}
	slices.SortFunc(t.Started, func(a, b agentproto.ActivityStarted) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Program, b.Program), cmp.Compare(btoi(a.Windows), btoi(b.Windows)))
	})
	for _, x := range cut(&t.Started) {
		t.OtherStarted += x.Count
	}
	for _, p := range prints {
		t.Prints = append(t.Prints, p)
	}
	slices.SortFunc(t.Prints, func(a, b agentproto.ActivityPrints) int {
		return cmp.Or(cmp.Compare(b.Pages, a.Pages), cmp.Compare(b.Jobs, a.Jobs), strings.Compare(a.Printer, b.Printer))
	})
	for _, x := range cut(&t.Prints) {
		t.OtherPrints.Jobs += x.Jobs
		t.OtherPrints.Pages += x.Pages
	}
	for _, n := range network {
		t.Network = append(t.Network, n)
	}
	slices.SortFunc(t.Network, func(a, b agentproto.ActivityNetwork) int {
		return cmp.Or(cmp.Compare(b.SentBytes+b.RecvBytes, a.SentBytes+a.RecvBytes), strings.Compare(a.Program, b.Program))
	})
	for _, x := range cut(&t.Network) {
		t.OtherNetwork.SentBytes += x.SentBytes
		t.OtherNetwork.RecvBytes += x.RecvBytes
	}
	return t
}

// cut keeps the first TotalRows of a list, giving the rest.
func cut[T any](list *[]T) []T {
	if len(*list) <= TotalRows {
		return nil
	}
	rest := (*list)[TotalRows:]
	*list = (*list)[:TotalRows]
	return rest
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
