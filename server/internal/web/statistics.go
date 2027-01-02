package web

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/activity"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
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
	Company   accounts.Company
	People    []activity.Person
	Computers []StatisticsComputer
	Units     []activity.Place // the newest state's groups whose every computer the account may see the statistics on
	Sites     []activity.Place // the records' sites so
}

// statisticsPlaces are the units (the newest state's groups) and the sites (their records') of the company's
// computers listed now, each with its computers, those whose every computer is shown only (decided 2026-12-31: a
// site's sums a person's with the right over each of its computers; its computers as they are now).
func (s *Server) statisticsPlaces(r *http.Request, ses auth.Session, c accounts.Company, shown []computers.Computer) (units, sites []activity.Place, err error) {
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		return nil, nil, err
	}
	all, allSites, err := activity.PlacesOf(r.Context(), s.Store, c.ID, st)
	if err != nil {
		return nil, nil, err
	}
	may := map[string]bool{}
	for _, pc := range shown {
		may[pc.ID] = true
	}
	every := func(pl activity.Place) bool {
		return !slices.ContainsFunc(pl.Computers, func(id string) bool { return !may[id] })
	}
	return slices.DeleteFunc(all, func(pl activity.Place) bool { return !every(pl) }),
		slices.DeleteFunc(allSites, func(pl activity.Place) bool { return !every(pl) }), nil
}

// StatisticsComputer is a computer with days kept on the list: its name, and how many people and the latest date.
type StatisticsComputer struct {
	computers.Computer
	activity.Machine
}

// PersonStatisticsPage is a person's days in a period, on the computers the account may see them on.
type PersonStatisticsPage struct {
	Company    accounts.Company
	Employee   string // their id as the agents give it (32 hex)
	EmployeeID string // and as the list has it (a UUID), for the link to their form
	Name       string
	IsAdmin    bool // a link to the employee's form
	// Own is the employee's own page (v1.5, part 44d): no link to the company's pages; Ref is the page's address's
	// part after statistics/ (their id, or "me" for their own)
	Own       bool
	Ref       string
	Computers []computers.Computer // those the account may see the days on, to choose one (an administrator's, the removed ones the person has days on too: no name)
	Period    activity.Period
	Oldest    string // the first date to choose (the days kept)
	Days      []activity.Day
	Totals    activity.Totals
	// Hours are the period's active time by the hour, as bars (the most the highest), for its shape
	Hours []HourBar
	// Notice is the company's notice on the employee's own page (v1.5, part 44e-4); nil, none (another's page, or the
	// newest state unreadable here)
	Notice *OwnNotice
}

// OwnNotice is the company's statistics as its newest state has them, for the employee's own page: on or off, the
// days, and the notice in its languages, the viewer's first (or the company's first), as the computers show it.
type OwnNotice struct {
	On               bool
	Announced, Start string
	Texts            []NoticeText
}

// NoticeText is the notice in one language, with the language's own name.
type NoticeText struct {
	verify.ActivityNotice
	Name string
}

// ownNotice is the notice of an activity member, the language lang first when it has it (nil member: off).
func ownNotice(a *verify.Activity, lang string) *OwnNotice {
	n := &OwnNotice{}
	if a == nil || !a.On {
		return n
	}
	n.On, n.Announced, n.Start = true, a.Announced, a.Start
	for _, x := range a.Notice {
		t := NoticeText{x, languageNames[x.Lang]}
		if x.Lang == lang {
			n.Texts = append([]NoticeText{t}, n.Texts...)
		} else {
			n.Texts = append(n.Texts, t)
		}
	}
	return n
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
	c, scope, shown, ok := s.statisticsScope(w, r, ses)
	if !ok {
		return
	}
	p := StatisticsPage{Company: c}
	var err error
	if p.People, err = activity.People(r.Context(), s.Store, c.ID, scope); err != nil {
		s.internal(w, r, err)
		return
	}
	machines, err := activity.Machines(r.Context(), s.Store, c.ID, scope)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	// The computers listed now, by name (a removed one's days are on its people's pages)
	for _, pc := range shown {
		if i := slices.IndexFunc(machines, func(m activity.Machine) bool { return m.ID == pc.ID }); i >= 0 {
			p.Computers = append(p.Computers, StatisticsComputer{pc, machines[i]})
		}
	}
	if p.Units, p.Sites, err = s.statisticsPlaces(r, ses, c, shown); err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "statistics", &ses, Page{Data: p})
}

func (s *Server) personStatisticsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, scope, ok := s.personStatistics(w, r, ses)
	if !ok {
		return
	}
	v, err := activity.View(r.Context(), s.Store, ses.AccountID, p.Company.ID, p.Employee, scope, p.Period)
	if errors.Is(err, activity.ErrNoDays) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Name, p.EmployeeID, p.Days, p.Totals = v.Name, v.EmployeeID, v.Days, v.Totals
	p.Hours = hourBars(p.Totals.HoursMs)
	s.render(w, r, http.StatusOK, "statistics_person", &ses, Page{Data: p})
}

// personStatistics is a person's page's or export's account's scope (nil: an administrator's), the employee, the
// period and the computers to choose from; ok false, written, when it isn't one to read (not found, a bad request).
func (s *Server) personStatistics(w http.ResponseWriter, r *http.Request, ses auth.Session) (PersonStatisticsPage, []string, bool) {
	c, scope, shown, ok := s.statisticsScope(w, r, ses)
	if !ok {
		return PersonStatisticsPage{}, nil, false
	}
	// The employee's id as the agents give it (32 hex), or as the list's form has it (a UUID)
	employee := strings.ReplaceAll(strings.ToLower(r.PathValue("employee")), "-", "")
	p := PersonStatisticsPage{Company: c, Employee: employee, IsAdmin: c.Role == "admin", Computers: shown, Ref: employee}
	if p.Period, p.Oldest, ok = s.statisticsPeriod(w, r); !ok {
		return p, nil, false
	}
	if p.IsAdmin { // the removed computers the person has days on, to choose one
		ids, err := activity.ComputersOf(r.Context(), s.Store, c.ID, p.Employee)
		if err != nil {
			s.internal(w, r, err)
			return p, nil, false
		}
		for _, id := range ids {
			if !slices.ContainsFunc(p.Computers, func(pc computers.Computer) bool { return pc.ID == id }) {
				p.Computers = append(p.Computers, computers.Computer{ID: id})
			}
		}
	}
	if p.Period.Computer != "" && !slices.ContainsFunc(p.Computers, func(pc computers.Computer) bool { return pc.ID == p.Period.Computer }) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return p, nil, false
	}
	return p, scope, true
}

// statisticsPeriod is the period asked (the week to today when none is) and the first date to choose; ok false, a
// bad request written, when it isn't one to read.
func (s *Server) statisticsPeriod(w http.ResponseWriter, r *http.Request) (activity.Period, string, bool) {
	now := s.Auth.Now()
	today := now.UTC().Truncate(24 * time.Hour)
	q := r.URL.Query()
	p := activity.Period{From: q.Get("from"), To: q.Get("to"), Computer: q.Get("computer")}
	if p.From == "" && p.To == "" {
		p.From, p.To = today.AddDate(0, 0, -StatisticsPeriod+1).Format(time.DateOnly), today.Format(time.DateOnly)
	}
	if !activity.CheckPeriod(p, now) {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return p, "", false
	}
	return p, today.AddDate(0, 0, -activity.MaxPeriod+1).Format(time.DateOnly), true
}

// ComputerStatisticsPage is a computer's statistics in a period: each person's time and programs on it, and its
// power.
type ComputerStatisticsPage struct {
	Company  accounts.Company
	Computer computers.Computer
	Period   activity.Period
	Oldest   string
	activity.ComputerViewed
	// Batteries are its batteries as the newest day in the period that names them gives them
	Batteries []activity.Battery
}

func (s *Server) computerStatisticsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, _, shown, ok := s.statisticsScope(w, r, ses)
	if !ok {
		return
	}
	i := slices.IndexFunc(shown, func(pc computers.Computer) bool { return pc.ID == r.PathValue("computer") })
	if i < 0 {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	p := ComputerStatisticsPage{Company: c, Computer: shown[i]}
	if p.Period, p.Oldest, ok = s.statisticsPeriod(w, r); !ok {
		return
	}
	p.Period.Computer = p.Computer.ID
	var err error
	if p.ComputerViewed, err = activity.ViewComputer(r.Context(), s.Store, ses.AccountID, c.ID, p.Computer.ID, p.Period); err != nil {
		s.internal(w, r, err)
		return
	}
	for _, d := range p.Power {
		if len(d.Power.Batteries) > 0 {
			p.Batteries = activity.Batteries(d.Power.Batteries)
			break
		}
	}
	s.render(w, r, http.StatusOK, "statistics_computer", &ses, Page{Data: p})
}

// SumsStatisticsPage is a unit's or a site's sums in a period, with no names.
type SumsStatisticsPage struct {
	Company accounts.Company
	Kind    string // "unit" or "site"
	Place   activity.Place
	Period  activity.Period
	Oldest  string
	// SumPeople is the fewest people of a day's sum kept past the days
	SumPeople int
	activity.Summed
	Hours []HourBar
}

// HoursWidth is the hours' chart's width.
func (SumsStatisticsPage) HoursWidth() int { return 24 * HourBarStep }

func (s *Server) unitStatisticsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.sumsStatisticsPage(w, r, ses, "unit")
}

func (s *Server) siteStatisticsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.sumsStatisticsPage(w, r, ses, "site")
}

func (s *Server) sumsStatisticsPage(w http.ResponseWriter, r *http.Request, ses auth.Session, kind string) {
	c, scope, shown, ok := s.statisticsScope(w, r, ses)
	if !ok {
		return
	}
	units, sites, err := s.statisticsPlaces(r, ses, c, shown)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	places := units
	if kind == "site" {
		places = sites
	}
	i := slices.IndexFunc(places, func(pl activity.Place) bool { return strings.EqualFold(pl.ID, r.PathValue(kind)) })
	if i < 0 {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	p := SumsStatisticsPage{Company: c, Kind: kind, Place: places[i], SumPeople: activity.SumPeople}
	// The period: up to SumsBack dates back, within the sums' retention (decided 2026-12-31), the days still kept
	// (MaxPeriod and today) whatever it is
	var back int
	if err := s.Store.Tx(r.Context(), store.System, func(tx pgx.Tx) (err error) {
		back, err = retention.Days(r.Context(), tx, c.ID, retention.ActivitySums)
		return err
	}); err != nil {
		s.internal(w, r, err)
		return
	}
	back = min(max(back, activity.MaxPeriod)+1, activity.SumsBack)
	now := s.Auth.Now()
	today := now.UTC().Truncate(24 * time.Hour)
	q := r.URL.Query()
	p.Period = activity.Period{From: q.Get("from"), To: q.Get("to")}
	if p.Period.From == "" && p.Period.To == "" {
		p.Period.From, p.Period.To = today.AddDate(0, 0, -StatisticsPeriod+1).Format(time.DateOnly), today.Format(time.DateOnly)
	}
	if !activity.CheckSums(p.Period, now, back) {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	p.Oldest = today.AddDate(0, 0, -back+1).Format(time.DateOnly)
	if p.Summed, err = activity.Sum(r.Context(), s.Store, ses.AccountID, c.ID, p.Place, p.Period, scope); err != nil {
		s.internal(w, r, err)
		return
	}
	p.Hours = hourBars(p.HoursMs)
	s.render(w, r, http.StatusOK, "statistics_sums", &ses, Page{Data: p})
}

// hourBars are a period's active time by the hour, as bars (the most the highest).
func hourBars(hours [24]int64) []HourBar {
	var most int64
	for _, h := range hours {
		most = max(most, h)
	}
	var out []HourBar
	for i, h := range hours {
		bar := HourBar{X: i * HourBarStep, Title: strconv.Itoa(i) + ":00 " + hoursMinutes(h)}
		if most > 0 && h > 0 {
			bar.H = max(1, int(h*HourBarHeight/most))
		}
		bar.Y = HourBarHeight - bar.H
		out = append(out, bar)
	}
	return out
}

// hoursMinutes is a time in milliseconds as hours and minutes (7:05).
func hoursMinutes(ms int64) string {
	m := ms / 60_000
	return strconv.FormatInt(m/60, 10) + ":" + strconv.FormatInt(m%60/10, 10) + strconv.FormatInt(m%10, 10)
}

// megabytes is a count of bytes in MB, to a tenth.
func megabytes(n int64) string { return strconv.FormatFloat(float64(n)/1e6, 'f', 1, 64) }
