package web

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/activity"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
)

// The statistics of the computers' use in the panel (v1.5, part 44c-3; docs/server.md, "Statistics of the
// computers' use"): the people with days kept, and a person's page, its days in a period and their sums. The
// company's administrators see all of them; a person with the right "statistics" the days people spent on the
// computers of their units as they are now (the newest signed state's); no one else, not by the right "data" either.
// Each opening of a person's page is an entry in the company's audit log (activity.view), in the transaction that
// reads its days.

// StatisticsPeriod is the days a person's page shows when none are asked: the week to today.
const StatisticsPeriod = 7

// StatisticsPage is the people with days kept on the computers the account may see them on.
type StatisticsPage struct {
	Company accounts.Company
	People  []activity.Person
}

// PersonStatisticsPage is a person's days in a period, on the computers the account may see them on.
type PersonStatisticsPage struct {
	Company    accounts.Company
	Employee   string // their id as the agents give it (32 hex)
	EmployeeID string // and as the list has it (a UUID), for the link to their form
	Name       string
	IsAdmin    bool                 // a link to the employee's form
	Computers  []computers.Computer // those the account may see the days on, to choose one (an administrator's, the removed ones the person has days on too: no name)
	Period     activity.Period
	Oldest     string // the first date to choose (the days kept)
	Days       []activity.Day
	Totals     activity.Totals
	// Hours are the period's active time by the hour, as bars (the most the highest), for its shape
	Hours []HourBar
}

// HourBar is an hour's bar: its place, its height in HourBarHeight, its hour and active time.
type HourBar struct {
	X, Y, H int
	Title   string
}

// The hours' bars: HourBarStep apart, HourBarHeight the highest.
const (
	HourBarStep   = 20
	HourBarHeight = 60
)

// HoursWidth is the hours' chart's width.
func (PersonStatisticsPage) HoursWidth() int { return 24 * HourBarStep }

// statisticsScope is the computers the account may see the statistics on (nil: all, an administrator's; empty:
// none) and those listed to choose from, by name; ok false, nothing written, when the page isn't the account's to
// see (written: not found).
func (s *Server) statisticsScope(w http.ResponseWriter, r *http.Request, ses auth.Session) (accounts.Company, []string, []computers.Computer, bool) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return c, nil, nil, false
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return c, nil, nil, false
	}
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return c, nil, nil, false
	}
	if !sc.Any(statements.RightStatistics) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return c, nil, nil, false
	}
	list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return c, nil, nil, false
	}
	var scope []string
	if !sc.All {
		scope = []string{}
	}
	var shown []computers.Computer
	for _, pc := range list {
		if sc.May(statements.RightStatistics, pc.ID) {
			shown = append(shown, pc)
			if !sc.All {
				scope = append(scope, pc.ID)
			}
		}
	}
	slices.SortFunc(shown, func(a, b computers.Computer) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return c, scope, shown, true
}

func (s *Server) statisticsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, scope, _, ok := s.statisticsScope(w, r, ses)
	if !ok {
		return
	}
	people, err := activity.People(r.Context(), s.Store, c.ID, scope)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "statistics", &ses, Page{Data: StatisticsPage{Company: c, People: people}})
}

func (s *Server) personStatisticsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, scope, shown, ok := s.statisticsScope(w, r, ses)
	if !ok {
		return
	}
	now := s.Auth.Now()
	today := now.UTC().Truncate(24 * time.Hour)
	q := r.URL.Query()
	// The employee's id as the agents give it (32 hex), or as the list's form has it (a UUID)
	employee := strings.ReplaceAll(strings.ToLower(r.PathValue("employee")), "-", "")
	p := PersonStatisticsPage{Company: c, Employee: employee, IsAdmin: c.Role == "admin", Computers: shown,
		Period: activity.Period{From: q.Get("from"), To: q.Get("to"), Computer: q.Get("computer")},
		Oldest: today.AddDate(0, 0, -activity.MaxPeriod+1).Format(time.DateOnly)}
	if p.Period.From == "" && p.Period.To == "" {
		p.Period.From, p.Period.To = today.AddDate(0, 0, -StatisticsPeriod+1).Format(time.DateOnly), today.Format(time.DateOnly)
	}
	if !activity.CheckPeriod(p.Period, now) {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	if p.IsAdmin { // the removed computers the person has days on, to choose one
		ids, err := activity.ComputersOf(r.Context(), s.Store, c.ID, p.Employee)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		for _, id := range ids {
			if !slices.ContainsFunc(p.Computers, func(pc computers.Computer) bool { return pc.ID == id }) {
				p.Computers = append(p.Computers, computers.Computer{ID: id})
			}
		}
	}
	if p.Period.Computer != "" && !slices.ContainsFunc(p.Computers, func(pc computers.Computer) bool { return pc.ID == p.Period.Computer }) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	v, err := activity.View(r.Context(), s.Store, ses.AccountID, c.ID, p.Employee, scope, p.Period)
	if errors.Is(err, activity.ErrNoDays) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Name, p.EmployeeID, p.Days, p.Totals = v.Name, v.EmployeeID, v.Days, v.Totals
	var most int64
	for _, h := range p.Totals.HoursMs {
		most = max(most, h)
	}
	for i, h := range p.Totals.HoursMs {
		bar := HourBar{X: i * HourBarStep, Title: strconv.Itoa(i) + ":00 " + hoursMinutes(h)}
		if most > 0 && h > 0 {
			bar.H = max(1, int(h*HourBarHeight/most))
		}
		bar.Y = HourBarHeight - bar.H
		p.Hours = append(p.Hours, bar)
	}
	s.render(w, r, http.StatusOK, "statistics_person", &ses, Page{Data: p})
}

// hoursMinutes is a time in milliseconds as hours and minutes (7:05).
func hoursMinutes(ms int64) string {
	m := ms / 60_000
	return strconv.FormatInt(m/60, 10) + ":" + strconv.FormatInt(m%60/10, 10) + strconv.FormatInt(m%10, 10)
}

// megabytes is a count of bytes in MB, to a tenth.
func megabytes(n int64) string { return strconv.FormatFloat(float64(n)/1e6, 'f', 1, 64) }
