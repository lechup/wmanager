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
// (a computer's and a date's each), the latest date. No time of theirs: that is a person's page's, in the audit log
// (decided 2026-12-31).
type Person struct {
	ID   string
	Name string
	Days int
	Last string
}

// People are the company's employees with days kept on the computers given (nil: all the company's), by name.
func People(ctx context.Context, s *store.Store, companyID string, computers []string) ([]Person, error) {
	if computers != nil && len(computers) == 0 {
		return nil, nil
	}
	var out []Person
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT replace(e.id::text, '-', ''), e.name, count(*), max(d.day)::text
		                            FROM activity_days d JOIN employees e ON e.id = d.employee_id AND e.company_id = d.company_id
		                            WHERE d.company_id = $1 AND ($2::text[] IS NULL OR d.computer_id = ANY($2))
		                            GROUP BY e.id, e.name ORDER BY e.name, e.id`, companyID, computers)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Person
			if err := rows.Scan(&p.ID, &p.Name, &p.Days, &p.Last); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// Day is a person's day on a computer as kept: the computer (its name, "" for one no longer the company's), the date,
// its active time, each hour's, the time not gathered (its other sums go into the period's: View).
type Day struct {
	Computer      string
	ComputerName  string
	Date          string
	ActiveMs      int64
	HoursMs       [24]int64
	NotGatheredMs int64
}

// Period is the dates of a person's page, From to To (YYYY-MM-DD, both in), and the one computer it shows ("" all).
type Period struct {
	From, To string
	Computer string
}

// CheckPeriod checks a period at now: dates, From not after To, at most MaxPeriod days, From not before the days
// kept (agentproto.ActivityKeep), To not after now's tomorrow.
func CheckPeriod(p Period, now time.Time) bool {
	from, err1 := time.Parse(time.DateOnly, p.From)
	to, err2 := time.Parse(time.DateOnly, p.To)
	today := now.UTC().Truncate(24 * time.Hour)
	return err1 == nil && err2 == nil && !from.After(to) && to.Sub(from) < MaxPeriod*24*time.Hour &&
		!from.Before(today.Add(-agentproto.ActivityKeep)) && !to.After(today.Add(24*time.Hour))
}

// Viewed is a person's page as read: their name and id as the list has it (a UUID), their days in the period (the
// newest first), the period's totals.
type Viewed struct {
	Name, EmployeeID string
	Days             []Day
	Totals           Totals
}

// Named is a computer by its id and its name ("" for one removed).
type Named struct{ ID, Name string }

// NamedComputersOf are the computers an employee of the company has days on, with their names (a removed one's ""),
// by name then id: the employee's own choice of one (v1.5, part 44d).
func NamedComputersOf(ctx context.Context, s *store.Store, companyID, employeeID string) ([]Named, error) {
	var out []Named
	if len(employeeID) != 32 || strings.Trim(employeeID, "0123456789abcdef") != "" {
		return nil, nil
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT d.computer_id, coalesce(c.name, '') FROM (SELECT DISTINCT computer_id FROM activity_days
		                              WHERE company_id = $1 AND employee_id = $2::uuid) d
		                            LEFT JOIN computers c ON c.id = d.computer_id AND c.company_id = $1
		                            ORDER BY c.name IS NULL, c.name, d.computer_id`, companyID, employeeID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Named, error) {
			var n Named
			return n, r.Scan(&n.ID, &n.Name)
		})
		return err
	})
	return out, err
}

// ComputersOf are the computers an employee of the company has days on (the removed ones' too), by id: an
// administrator's choice of one (no entry: the ids only).
func ComputersOf(ctx context.Context, s *store.Store, companyID, employeeID string) ([]string, error) {
	var out []string
	if len(employeeID) != 32 || strings.Trim(employeeID, "0123456789abcdef") != "" {
		return nil, nil
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT ARRAY(SELECT DISTINCT computer_id FROM activity_days WHERE company_id = $1 AND employee_id = $2::uuid ORDER BY 1)`,
			companyID, employeeID).Scan(&out)
	})
	return out, err
}

// View reads a person's days in the period on the computers given (nil: all the company's), each day's sums added to
// the period's as it is read (a day holds megabytes at most; the period, 90 of them on each computer); and keeps the
// view in the company's audit log in the same transaction (activity.view: who, whose, the period), so no day is shown
// without its entry. ErrNoDays when there is no such employee, or, on the computers given (not all), the person has no
// day there at all (the period aside): nothing shown, no entry.
func View(ctx context.Context, s *store.Store, accountID, companyID, employeeID string, computers []string, p Period) (Viewed, error) {
	return read(ctx, s, accountID, companyID, employeeID, computers, p, "activity.view", false)
}

// Export reads a person's days as View does, for their export (v1.5, part 44c-4c): its entry activity.export.
func Export(ctx context.Context, s *store.Store, accountID, companyID, employeeID string, computers []string, p Period) (Viewed, error) {
	return read(ctx, s, accountID, companyID, employeeID, computers, p, "activity.export", false)
}

// ViewOwn and ExportOwn read the days of the employee the account is bound to (v1.5, part 44d), on all the company's
// computers, as View and Export do: the binding checked in the same transaction (one bound no more, or who left,
// ErrNoDays), the entry's "own" true.
func ViewOwn(ctx context.Context, s *store.Store, accountID, companyID, employeeID string, p Period) (Viewed, error) {
	return read(ctx, s, accountID, companyID, employeeID, nil, p, "activity.view", true)
}

// ExportOwn is ViewOwn for the export.
func ExportOwn(ctx context.Context, s *store.Store, accountID, companyID, employeeID string, p Period) (Viewed, error) {
	return read(ctx, s, accountID, companyID, employeeID, nil, p, "activity.export", true)
}

// read is View's and Export's, the entry's action theirs; own, the account's own (its binding to the employee).
func read(ctx context.Context, s *store.Store, accountID, companyID, employeeID string, computers []string, p Period, action string, own bool) (Viewed, error) {
	var v Viewed
	if computers != nil && len(computers) == 0 || len(employeeID) != 32 || strings.Trim(employeeID, "0123456789abcdef") != "" {
		return v, ErrNoDays
	}
	sum := NewSummer()
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var held bool
		if err := tx.QueryRow(ctx, `SELECT e.name, e.id::text, EXISTS (SELECT 1 FROM activity_days d WHERE d.company_id = e.company_id AND d.employee_id = e.id
		                                                               AND ($3::text[] IS NULL OR d.computer_id = ANY($3)))
		                            FROM employees e WHERE e.id = $1::uuid AND e.company_id = $2
		                              AND (NOT $4 OR e.left_on IS NULL AND EXISTS (SELECT 1 FROM employee_accounts b
		                                   WHERE b.employee_id = e.id AND b.company_id = e.company_id AND b.account_id::text = $5)
		                                AND NOT EXISTS (SELECT 1 FROM companies c WHERE c.id = e.company_id AND c.closed_at IS NOT NULL))`, employeeID, companyID, computers, own, accountID).Scan(&v.Name, &v.EmployeeID, &held); err != nil {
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
			var raw string
			if err := rows.Scan(&d.Computer, &d.ComputerName, &d.Date, &d.ActiveMs, &hours, &d.NotGatheredMs, &raw); err != nil {
				return err
			}
			copy(d.HoursMs[:], hours)
			var sums Sums
			if err := json.Unmarshal([]byte(raw), &sums); err != nil {
				return err
			}
			sum.Add(d, sums)
			v.Days = append(v.Days, d)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		details := map[string]any{"employee": employeeID, "from": p.From, "to": p.To}
		if p.Computer != "" {
			details["computer"] = p.Computer
		}
		if own {
			details["own"] = true
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, action, details)
		return err
	})
	if err != nil {
		return Viewed{}, err
	}
	v.Totals = sum.Totals()
	return v, nil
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

// TotalRows is how many of each kind Totals lists; the rest are summed in its others. SumKeys is how many of each
// kind a period's sums tell apart: past them, a new program (page title, printer...) is summed in the others at once
// (a computer giving days of new names each could otherwise fill the server's memory with one page).
const (
	TotalRows = 100
	SumKeys   = 5000
)

type (
	progKey  struct{ program, kind, app string }
	titleKey struct{ browser, title string }
	startKey struct {
		program string
		windows bool
	}
)

// Summer sums a period's days, one at a time (Add), into its Totals.
type Summer struct {
	t        Totals
	programs map[progKey]int64
	names    map[progKey]string
	titles   map[titleKey]int64
	started  map[startKey]int64
	prints   map[string]agentproto.ActivityPrints
	network  map[string]agentproto.ActivityNetwork
}

// NewSummer is a period's sums, empty.
func NewSummer() *Summer {
	return &Summer{programs: map[progKey]int64{}, names: map[progKey]string{}, titles: map[titleKey]int64{},
		started: map[startKey]int64{}, prints: map[string]agentproto.ActivityPrints{}, network: map[string]agentproto.ActivityNetwork{}}
}

// room says whether a map takes a key: one it has, or a new one below SumKeys.
func room[K comparable, V any](m map[K]V, k K) bool {
	_, ok := m[k]
	return ok || len(m) < SumKeys
}

// Add adds a day and its sums.
func (sm *Summer) Add(d Day, sums Sums) {
	t := &sm.t
	{
		t.ActiveMs += d.ActiveMs
		t.NotGatheredMs += d.NotGatheredMs
		for i, h := range d.HoursMs {
			t.HoursMs[i] += h
		}
		for _, p := range sums.Programs {
			k := progKey{p.Program, p.Kind, p.App}
			if !room(sm.programs, k) {
				t.OtherProgramsMs += p.Ms
				continue
			}
			sm.programs[k] += p.Ms
			if p.Name != "" {
				sm.names[k] = p.Name
			}
		}
		t.OtherProgramsMs += sums.OtherPrograms
		for _, x := range sums.Titles {
			if k := (titleKey{x.Browser, x.Title}); room(sm.titles, k) {
				sm.titles[k] += x.Ms
			} else {
				t.OtherTitlesMs += x.Ms
			}
		}
		t.OtherTitlesMs += sums.OtherTitles
		for _, x := range sums.Started {
			if k := (startKey{x.Program, x.Windows}); room(sm.started, k) {
				sm.started[k] += x.Count
			} else {
				t.OtherStarted += x.Count
			}
		}
		t.OtherStarted += sums.OtherStarted
		for _, x := range sums.Prints {
			if !room(sm.prints, x.Printer) {
				t.OtherPrints.Jobs, t.OtherPrints.Pages = t.OtherPrints.Jobs+x.Jobs, t.OtherPrints.Pages+x.Pages
				continue
			}
			p := sm.prints[x.Printer]
			p.Printer, p.Jobs, p.Pages = x.Printer, p.Jobs+x.Jobs, p.Pages+x.Pages
			sm.prints[x.Printer] = p
		}
		t.OtherPrints.Jobs += sums.OtherPrints.Jobs
		t.OtherPrints.Pages += sums.OtherPrints.Pages
		for _, x := range sums.Network {
			k := strings.ToLower(x.Program)
			if !room(sm.network, k) {
				t.OtherNetwork.SentBytes, t.OtherNetwork.RecvBytes = t.OtherNetwork.SentBytes+x.SentBytes, t.OtherNetwork.RecvBytes+x.RecvBytes
				continue
			}
			n := sm.network[k]
			n.Program, n.SentBytes, n.RecvBytes = x.Program, n.SentBytes+x.SentBytes, n.RecvBytes+x.RecvBytes
			sm.network[k] = n
		}
		t.OtherNetwork.SentBytes += sums.OtherNetwork.SentBytes
		t.OtherNetwork.RecvBytes += sums.OtherNetwork.RecvBytes
	}
}

// Totals are the period's sums: each kind the most first, TotalRows of it, the rest in its others.
func (sm *Summer) Totals() Totals {
	t := sm.t
	for k, ms := range sm.programs {
		t.Programs = append(t.Programs, agentproto.ActivityProgram{Program: k.program, Name: sm.names[k], Kind: k.kind, App: k.app, Ms: ms})
	}
	slices.SortFunc(t.Programs, func(a, b agentproto.ActivityProgram) int {
		return cmp.Or(cmp.Compare(b.Ms, a.Ms), strings.Compare(a.Program, b.Program), strings.Compare(a.Kind, b.Kind), strings.Compare(a.App, b.App))
	})
	for _, p := range cut(&t.Programs) {
		t.OtherProgramsMs += p.Ms
	}
	for k, ms := range sm.titles {
		t.Titles = append(t.Titles, agentproto.ActivityTitle{Browser: k.browser, Title: k.title, Ms: ms})
	}
	slices.SortFunc(t.Titles, func(a, b agentproto.ActivityTitle) int {
		return cmp.Or(cmp.Compare(b.Ms, a.Ms), strings.Compare(a.Title, b.Title), strings.Compare(a.Browser, b.Browser))
	})
	for _, x := range cut(&t.Titles) {
		t.OtherTitlesMs += x.Ms
	}
	for k, n := range sm.started {
		t.Started = append(t.Started, agentproto.ActivityStarted{Program: k.program, Windows: k.windows, Count: n})
	}
	slices.SortFunc(t.Started, func(a, b agentproto.ActivityStarted) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Program, b.Program), cmp.Compare(btoi(a.Windows), btoi(b.Windows)))
	})
	for _, x := range cut(&t.Started) {
		t.OtherStarted += x.Count
	}
	for _, p := range sm.prints {
		t.Prints = append(t.Prints, p)
	}
	slices.SortFunc(t.Prints, func(a, b agentproto.ActivityPrints) int {
		return cmp.Or(cmp.Compare(b.Pages, a.Pages), cmp.Compare(b.Jobs, a.Jobs), strings.Compare(a.Printer, b.Printer))
	})
	for _, x := range cut(&t.Prints) {
		t.OtherPrints.Jobs += x.Jobs
		t.OtherPrints.Pages += x.Pages
	}
	for _, n := range sm.network {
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
