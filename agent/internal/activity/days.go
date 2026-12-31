package activity

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// The day's sums (docs/v1.5.md, "How it reaches the server"): for each person and day on the computer, the active
// time, per hour of the day, per foreground program and per browser's page title; the time a session of theirs had no
// helper in it, "not gathered"; and the programs started for them (sources.go). No sample is kept, no time of day
// finer than an hour.

// The limits of a day's sums, per person: the different page titles and programs kept; beyond them, "other"
const (
	MaxTitles   = 500
	MaxPrograms = 500
)

// The pace of the samples: one is taken when at least MinGap after the last taken, and counts for the time since it,
// at most Step
const (
	Step   = 5 * time.Second
	MinGap = 4 * time.Second
)

// Day is a person's day on the computer, its times in milliseconds.
type Day struct {
	Date     string `json:"date"`     // the computer's day, YYYY-MM-DD
	Employee string `json:"employee"` // the employee's id on the company's list
	ActiveMs int64  `json:"active_ms"`
	// HoursMs is the active time in each hour of the day by the computer's clock (a day of 25 hours counts its
	// repeated hour twice in one)
	HoursMs       [24]int64     `json:"hours_ms"`
	Programs      []ProgramTime `json:"programs"`
	OtherPrograms int64         `json:"other_programs_ms"` // past MaxPrograms
	Titles        []TitleTime   `json:"titles"`
	OtherTitles   int64         `json:"other_titles_ms"` // past MaxTitles
	NotGathered   int64         `json:"not_gathered_ms"` // a session of theirs without a helper in it
	// the programs started for them, in the background too (Windows' event 4688), by how often
	Started      []StartedProgram `json:"started"`
	OtherStarted int64            `json:"other_started"` // past MaxPrograms
	// Marks are the newest record of each log counted into the day: kept with its sums, so an event read again (its
	// bookmark kept before the day's sums were, then the service stopped) isn't counted twice
	Marks map[string]int64 `json:"marks,omitempty"`
	// their prints, per printer (Windows' PrintService event 307), never a document's name
	Prints      []PrintCount `json:"prints"`
	OtherPrints PrintCount   `json:"other_prints"` // past MaxPrinters, Printer empty
	// the computer's power and battery, in its own row (Employee Computer) only
	Power *Power `json:"power,omitempty"`
	// their network per program (Windows' SRUM), the bytes sent and received
	Network      []NetworkUse `json:"network"`
	OtherNetwork NetworkUse   `json:"other_network"` // past MaxPrograms, Program empty
}

// ProgramTime is the active time with a program in the foreground.
type ProgramTime struct {
	Program string `json:"program"` // its path, the profile's folder written %USERPROFILE%
	Name    string `json:"name"`
	Kind    string `json:"kind"` // Sample's kinds
	App     string `json:"app"`  // a site opened as an app, in Program the browser
	Ms      int64  `json:"ms"`
}

// TitleTime is the active time with a browser's page in the foreground.
type TitleTime struct {
	Browser string `json:"browser"` // the browser's file name
	Title   string `json:"title"`
	Ms      int64  `json:"ms"`
}

// StartedProgram is a program started for a person that day, how often.
type StartedProgram struct {
	Program string `json:"program"` // its path, the profile's folder written %USERPROFILE%
	Windows bool   `json:"windows"` // Windows' own: under its folder
	Count   int64  `json:"count"`
}

// PrintCount is a person's prints that day on a printer: the jobs, and their pages.
type PrintCount struct {
	Printer string `json:"printer"`
	Jobs    int64  `json:"jobs"`
	Pages   int64  `json:"pages"`
}

// NetworkUse is a program's network in a person's day.
type NetworkUse struct {
	Program   string `json:"program"` // its path, the profile's folder written %USERPROFILE%
	SentBytes int64  `json:"sent_bytes"`
	RecvBytes int64  `json:"recv_bytes"`
}

// NetworkRow is a row of SRUM's network table, its account told: an hour's bytes of a program's.
type NetworkRow struct {
	At         time.Time // the row's time (SRUM's, UTC: written about hourly)
	Employee   string
	Program    string
	Sent, Recv int64
}

// Computer is the Employee of a computer's own row: its power's (part 44b-3), of the computer rather than a person.
const Computer = ""

// Power is a computer's day of power and battery (part 44b-3).
type Power struct {
	Sleeps       int64     `json:"sleeps"`       // returns from sleep (Windows' Power-Troubleshooter event 1)
	Hibernations int64     `json:"hibernations"` // returns from hibernation (the same event, to state S4)
	SleptMs      int64     `json:"slept_ms"`     // the day's share of both
	OnMainsMs    int64     `json:"on_mains_ms"`  // active on the mains (the battery report's stretches)
	OnBatteryMs  int64     `json:"on_battery_ms"`
	Batteries    []Battery `json:"batteries,omitempty"` // as the day's last report gave them; none without a battery
}

// Battery is a battery as the battery report gives it.
type Battery struct {
	Name      string `json:"name"`       // the report's id of it: its maker's model
	DesignMWh int64  `json:"design_mwh"` // its capacity as designed
	FullMWh   int64  `json:"full_mwh"`   // its full-charge capacity now
	Cycles    int64  `json:"cycles"`
}

// MaxPrinters is the most printers a person's day lists; beyond them, "other".
const MaxPrinters = 100

// Gatherer sums the samples of the employees' sessions into their days. Safe for use by more than one goroutine.
type Gatherer struct {
	loc  *time.Location
	mu   sync.Mutex
	days map[dayKey]*day
	last map[uint32]taken // each session's last sample taken
	// each employee's end of the time last counted active, by the wall clock: one employee's sessions together count
	// no more than the time that passed
	counted map[string]time.Time
	// elapsed is the time that passed from one sample to the next: the monotonic clock's (Time.Sub); the tests' own
	elapsed func(from, to time.Time) time.Duration
	dirty   map[string]bool             // the dates changed since Dirty
	marks   map[string]map[string]int64 // each date's newest record counted, per log
	// OnNotGathered, when set, is told of each stretch counted not gathered (the service's log); set before use
	OnNotGathered func(employee string, at time.Time, passed time.Duration)
}

type dayKey struct{ date, employee string }

type programKey struct{ program, kind, app string }

type titleKey struct{ browser, title string }

type day struct {
	Day
	programs map[programKey]*ProgramTime
	titles   map[titleKey]int64
	started  map[string]*StartedProgram
	prints   map[string]*PrintCount
	network  map[string]*NetworkUse
}

type taken struct {
	employee string
	at       time.Time
}

// NewGatherer sums by the days of loc (the computer's own zone, time.Local).
func NewGatherer(loc *time.Location) *Gatherer {
	return &Gatherer{loc: loc, days: map[dayKey]*day{}, last: map[uint32]taken{}, counted: map[string]time.Time{},
		elapsed: func(from, to time.Time) time.Duration { return to.Sub(from) }, dirty: map[string]bool{},
		marks: map[string]map[string]int64{}}
}

// Take adds a sample of a session of an employee's, made at at (time.Now(), its monotonic reading kept); locked is
// the service's own knowledge of the session's lock. It counts the time since the session's last sample taken, at
// most Step, for the sample's program and page when the sample is active. A sample under MinGap after the last taken
// is dropped (false): the helper may not send more often than every 5 seconds, and feeding it faster gains nothing.
// The time that passed is the monotonic clock's, so a wall clock set forward or back counts no more; the hours it
// goes to are the wall clock's. One employee's sessions together count no more than the time that passed.
func (g *Gatherer) Take(session uint32, employee string, locked bool, at time.Time, s Sample) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	prev, ok := g.last[session]
	same := ok && prev.employee == employee
	var passed time.Duration
	if same {
		if passed = g.elapsed(prev.at, at); passed >= 0 && passed < MinGap {
			return false
		}
	}
	g.last[session] = taken{employee, at}
	if !same || passed < 0 || !s.Active(locked) {
		return true // the first of a session, or after a clock set back without a monotonic reading: no time before it
	}
	to := at.Round(0) // the wall clock alone
	from := to.Add(-min(passed, Step))
	if c, ok := g.counted[employee]; ok && c.After(from) {
		if c.Sub(to) > 2*Step { // counted ahead of the wall clock: it was set back
			delete(g.counted, employee)
		} else if from = c; !from.Before(to) {
			return true // another session of theirs counted this time already
		}
	}
	g.counted[employee] = to
	g.split(employee, from, to, func(d *day, hour int, ms int64) {
		d.ActiveMs += ms
		d.HoursMs[hour] += ms
		d.addProgram(programKey{s.Program, s.Kind, s.App}, s.Name, ms)
		if s.Title != "" {
			d.addTitle(titleKey{strings.ToLower(baseName(s.Program)), s.Title}, ms)
		}
	})
	return true
}

// Ended forgets a session (signed out, or its helper gone): its next sample counts no time before it.
func (g *Gatherer) Ended(session uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.last, session)
}

// MaxNotGathered is the most one call of NotGathered counts.
const MaxNotGathered = time.Hour

// NotGathered adds the time passed before at (the monotonic clock's, at most MaxNotGathered) of an employee's session
// that had no helper in it.
func (g *Gatherer) NotGathered(employee string, at time.Time, passed time.Duration) {
	if passed <= 0 {
		return
	}
	passed = min(passed, MaxNotGathered)
	g.mu.Lock()
	to := at.Round(0)
	g.split(employee, to.Add(-passed), to, func(d *day, _ int, ms int64) { d.NotGathered += ms })
	g.mu.Unlock()
	if g.OnNotGathered != nil {
		g.OnNotGathered(employee, to, passed)
	}
}

// split hands each hour of the computer's clock from from to to its part, in milliseconds.
func (g *Gatherer) split(employee string, from, to time.Time, add func(d *day, hour int, ms int64)) {
	for from.Before(to) {
		l := from.In(g.loc)
		next := time.Date(l.Year(), l.Month(), l.Day(), l.Hour()+1, 0, 0, 0, g.loc)
		if !next.After(from) { // a zone's change that repeats the hour
			next = from.Add(time.Hour).Truncate(time.Hour)
		}
		end := next
		if to.Before(end) {
			end = to
		}
		if ms := end.Sub(from).Milliseconds(); ms > 0 {
			add(g.day(l.Format(time.DateOnly), employee), l.Hour(), ms)
		}
		from = end
	}
}

func (g *Gatherer) day(date, employee string) *day {
	g.dirty[date] = true
	k := dayKey{date, employee}
	d := g.days[k]
	if d == nil {
		d = &day{Day: Day{Date: date, Employee: employee}, programs: map[programKey]*ProgramTime{},
			titles: map[titleKey]int64{}, started: map[string]*StartedProgram{},
			prints: map[string]*PrintCount{}, network: map[string]*NetworkUse{}}
		g.days[k] = d
	}
	return d
}

func (d *day) addProgram(k programKey, name string, ms int64) {
	if p := d.programs[k]; p != nil {
		p.Ms += ms
		if p.Name == "" {
			p.Name = name
		}
		return
	}
	if len(d.programs) >= MaxPrograms {
		d.OtherPrograms += ms
		return
	}
	d.programs[k] = &ProgramTime{Program: k.program, Name: name, Kind: k.kind, App: k.app, Ms: ms}
}

func (d *day) addTitle(k titleKey, ms int64) {
	if _, ok := d.titles[k]; !ok && len(d.titles) >= MaxTitles {
		d.OtherTitles += ms
		return
	}
	d.titles[k] += ms
}

func (d *day) addStarted(program string, windows bool, n int64) {
	if p := d.started[program]; p != nil {
		p.Count += n
		return
	}
	if len(d.started) >= MaxPrograms {
		d.OtherStarted += n
		return
	}
	d.started[program] = &StartedProgram{Program: program, Windows: windows, Count: n}
}

func (d *day) addPrints(printer string, jobs, pages int64) {
	p := d.prints[printer]
	if p == nil {
		if len(d.prints) >= MaxPrinters {
			d.OtherPrints.Jobs += jobs
			d.OtherPrints.Pages += pages
			return
		}
		p = &PrintCount{Printer: printer}
		d.prints[printer] = p
	}
	p.Jobs += jobs
	p.Pages += pages
}

// Printed counts a print of an employee's at at (the event's time): a job of pages on a printer, the event the record
// of a log; false when its date counted it already (Started's).
func (g *Gatherer) Printed(employee string, at time.Time, printer string, pages int64, log string, record int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	d, ok := g.counting(employee, at, log, record)
	if ok {
		d.addPrints(printer, 1, max(pages, 0))
	}
	return ok
}

// Started counts a program started for an employee at at (the event's time), Windows' own or not, the event the
// record of a log; false when its date counted that record or a newer one of the log already (an event read again).
func (g *Gatherer) Started(employee string, at time.Time, program string, windows bool, log string, record int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	d, ok := g.counting(employee, at, log, record)
	if ok {
		d.addStarted(program, windows, 1)
	}
	return ok
}

// counting is the day an event of a log is counted into, and false when its date counted it already; its record is
// marked counted.
func (g *Gatherer) counting(employee string, at time.Time, log string, record int64) (*day, bool) {
	return g.countingOn(at.In(g.loc).Format(time.DateOnly), employee, log, record)
}

func (g *Gatherer) countingOn(date, employee string, log string, record int64) (*day, bool) {
	if record <= g.marks[date][log] {
		return nil, false
	}
	d := g.day(date, employee)
	g.mark(date, log, record)
	if d.Marks == nil {
		d.Marks = map[string]int64{}
	}
	d.Marks[log] = record
	return d, true
}

// piece is a stretch's part on one day of the computer's clock.
type piece struct {
	date     string
	from, to time.Time
}

// pieces splits from to to by the computer's days.
func (g *Gatherer) pieces(from, to time.Time) []piece {
	var out []piece
	for from.Before(to) {
		l := from.In(g.loc)
		date := l.Format(time.DateOnly)
		end := time.Date(l.Year(), l.Month(), l.Day()+1, 0, 0, 0, 0, g.loc)
		// A midnight a zone's change skips (the Azores, Chile, Cuba: 00:00 to 01:00) is given as the day's 23:00: the
		// next day begins at the change, an hour on
		for !end.After(from) || end.In(g.loc).Format(time.DateOnly) == date {
			end = end.Add(time.Hour)
		}
		if to.Before(end) {
			end = to
		}
		out = append(out, piece{date, from, end})
		from = end
	}
	return out
}

func (d *day) power() *Power {
	if d.Power == nil {
		d.Power = &Power{}
	}
	return d.Power
}

// Slept counts a return from sleep or hibernation at wake, an event the record of a log: on the day of its wake, and
// its time asleep (spans, those of it gathering was on in) on the days it falls on; a date counts a record once.
func (g *Gatherer) Slept(wake time.Time, spans []Period, hibernated bool, log string, record int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	got := map[string]*day{} // the dates counting the record: their day; nil, a date that counted it already
	take := func(date string) *day {
		d, seen := got[date]
		if !seen {
			d, _ = g.countingOn(date, Computer, log, record)
			got[date] = d
		}
		return d
	}
	if d := take(wake.In(g.loc).Format(time.DateOnly)); d != nil {
		if hibernated {
			d.power().Hibernations++
		} else {
			d.power().Sleeps++
		}
	}
	for _, s := range spans {
		for _, p := range g.pieces(s.From, s.To) {
			if d := take(p.date); d != nil {
				d.power().SleptMs += p.to.Sub(p.from).Milliseconds()
			}
		}
	}
}

func (d *day) addNetwork(program string, sent, recv int64) {
	n := d.network[program]
	if n == nil {
		if len(d.network) >= MaxPrograms {
			d.OtherNetwork.SentBytes += sent
			d.OtherNetwork.RecvBytes += recv
			return
		}
		n = &NetworkUse{Program: program}
		d.network[program] = n
	}
	n.SentBytes += sent
	n.RecvBytes += recv
}

// networkMark is the mark of SRUM's rows: each date's newest row time counted, Unix ms.
const networkMark = "network"

// Networked counts a read of SRUM's network table: each row on its time's day, a date counting only the rows newer
// than those it counted before (SRUM writes an hour's rows together, so a read takes them all or none), whatever
// the rows' order.
func (g *Gatherer) Networked(rows []NetworkRow) {
	g.mu.Lock()
	defer g.mu.Unlock()
	newest := map[string]int64{} // the marks kept after the read: the rows of an hour all against the mark before it
	for _, r := range rows {
		date := r.At.In(g.loc).Format(time.DateOnly)
		at := r.At.UnixMilli()
		if at <= g.marks[date][networkMark] || r.Sent < 0 || r.Recv < 0 {
			continue
		}
		g.day(date, r.Employee).addNetwork(r.Program, r.Sent, r.Recv)
		newest[date] = max(newest[date], at)
	}
	for date, at := range newest {
		g.mark(date, networkMark, at)
		for k, d := range g.days { // kept with each of the date's days: any of them taken back keeps the mark
			if k.date == date {
				if d.Marks == nil {
					d.Marks = map[string]int64{}
				}
				d.Marks[networkMark] = max(d.Marks[networkMark], at)
			}
		}
	}
}

// powerMark is the mark of the battery report's stretches: each date's end of the stretches counted, Unix ms.
const powerMark = "power"

// Powered counts a stretch from from to to active, on battery or on the mains (the battery report's), on the days it
// falls on: a date counts only what is past its stretches counted, so a report read again counts nothing twice.
func (g *Gatherer) Powered(from, to time.Time, onBattery bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, p := range g.pieces(from, to) {
		start, end := max(p.from.UnixMilli(), g.marks[p.date][powerMark]), p.to.UnixMilli()
		if end <= start {
			continue
		}
		d := g.day(p.date, Computer)
		if onBattery {
			d.power().OnBatteryMs += end - start
		} else {
			d.power().OnMainsMs += end - start
		}
		g.mark(p.date, powerMark, end)
		if d.Marks == nil {
			d.Marks = map[string]int64{}
		}
		d.Marks[powerMark] = max(d.Marks[powerMark], end)
	}
}

// Batteries keeps the batteries as a report made at at gave them, on its day.
func (g *Gatherer) Batteries(at time.Time, b []Battery) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.day(at.In(g.loc).Format(time.DateOnly), Computer).power().Batteries = slices.Clone(b)
}

// Renumbered drops a log's marks above its newest record (the log made anew: its records numbered from 1 again; the
// old log's marks are above its newest, the new one's own aren't), the days kept again.
func (g *Gatherer) Renumbered(log string, newest int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for date, m := range g.marks {
		if m[log] > newest {
			delete(m, log)
			g.dirty[date] = true
		}
	}
	for _, d := range g.days {
		if d.Marks[log] > newest {
			delete(d.Marks, log)
		}
	}
}

func (g *Gatherer) mark(date, log string, record int64) {
	if g.marks[date] == nil {
		g.marks[date] = map[string]int64{}
	}
	g.marks[date][log] = max(g.marks[date][log], record)
}

// Days gives the sums of a date, a Day per employee in order, their programs and titles by time spent.
func (g *Gatherer) Days(date string) []Day {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []Day
	for k, d := range g.days {
		if k.date == date {
			out = append(out, d.snapshot())
		}
	}
	slices.SortFunc(out, func(a, b Day) int { return strings.Compare(a.Employee, b.Employee) })
	return out
}

// Dates gives the dates with sums, in order.
func (g *Gatherer) Dates() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	seen := map[string]bool{}
	for k := range g.days {
		seen[k.date] = true
	}
	var out []string
	for d := range seen {
		out = append(out, d)
	}
	slices.Sort(out)
	return out
}

func (d *day) snapshot() Day {
	out := d.Day
	out.Marks = maps.Clone(d.Marks)
	out.Programs = make([]ProgramTime, 0, len(d.programs))
	for _, p := range d.programs {
		out.Programs = append(out.Programs, *p)
	}
	slices.SortFunc(out.Programs, func(a, b ProgramTime) int {
		return cmp.Or(cmp.Compare(b.Ms, a.Ms), strings.Compare(a.Program, b.Program), strings.Compare(a.Kind, b.Kind),
			strings.Compare(a.App, b.App))
	})
	out.Titles = make([]TitleTime, 0, len(d.titles))
	for k, ms := range d.titles {
		out.Titles = append(out.Titles, TitleTime{Browser: k.browser, Title: k.title, Ms: ms})
	}
	slices.SortFunc(out.Titles, func(a, b TitleTime) int {
		return cmp.Or(cmp.Compare(b.Ms, a.Ms), strings.Compare(a.Browser, b.Browser), strings.Compare(a.Title, b.Title))
	})
	out.Started = make([]StartedProgram, 0, len(d.started))
	for _, p := range d.started {
		out.Started = append(out.Started, *p)
	}
	slices.SortFunc(out.Started, func(a, b StartedProgram) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Program, b.Program))
	})
	out.Prints = make([]PrintCount, 0, len(d.prints))
	for _, p := range d.prints {
		out.Prints = append(out.Prints, *p)
	}
	slices.SortFunc(out.Prints, func(a, b PrintCount) int {
		return cmp.Or(cmp.Compare(b.Pages, a.Pages), cmp.Compare(b.Jobs, a.Jobs), strings.Compare(a.Printer, b.Printer))
	})
	if d.Power != nil {
		p := *d.Power
		p.Batteries = slices.Clone(p.Batteries)
		out.Power = &p
	}
	out.Network = make([]NetworkUse, 0, len(d.network))
	for _, n := range d.network {
		out.Network = append(out.Network, *n)
	}
	slices.SortFunc(out.Network, func(a, b NetworkUse) int {
		return cmp.Or(cmp.Compare(b.SentBytes+b.RecvBytes, a.SentBytes+a.RecvBytes), strings.Compare(a.Program, b.Program))
	})
	return out
}

// Restore takes back days kept on the computer (Store), as a restarted service goes on with its day; a day already
// summed here is added to.
func (g *Gatherer) Restore(days []Day) {
	g.mu.Lock()
	defer g.mu.Unlock()
	dirty := maps.Clone(g.dirty) // what is taken back is kept already
	defer func() { g.dirty = dirty }()
	for _, in := range days {
		d := g.day(in.Date, in.Employee)
		d.ActiveMs += in.ActiveMs
		for h, ms := range in.HoursMs {
			d.HoursMs[h] += ms
		}
		for _, p := range in.Programs {
			d.addProgram(programKey{p.Program, p.Kind, p.App}, p.Name, p.Ms)
		}
		d.OtherPrograms += in.OtherPrograms
		for _, t := range in.Titles {
			d.addTitle(titleKey{t.Browser, t.Title}, t.Ms)
		}
		d.OtherTitles += in.OtherTitles
		d.NotGathered += in.NotGathered
		for _, p := range in.Started {
			d.addStarted(p.Program, p.Windows, p.Count)
		}
		d.OtherStarted += in.OtherStarted
		for log, r := range in.Marks {
			if d.Marks == nil {
				d.Marks = map[string]int64{}
			}
			d.Marks[log] = max(d.Marks[log], r)
			g.mark(in.Date, log, r)
		}
		for _, p := range in.Prints {
			d.addPrints(p.Printer, p.Jobs, p.Pages)
		}
		d.OtherPrints.Jobs += in.OtherPrints.Jobs
		d.OtherPrints.Pages += in.OtherPrints.Pages
		for _, n := range in.Network {
			d.addNetwork(n.Program, n.SentBytes, n.RecvBytes)
		}
		d.OtherNetwork.SentBytes += in.OtherNetwork.SentBytes
		d.OtherNetwork.RecvBytes += in.OtherNetwork.RecvBytes
		if p := in.Power; p != nil {
			q := d.power()
			q.Sleeps += p.Sleeps
			q.Hibernations += p.Hibernations
			q.SleptMs += p.SleptMs
			q.OnMainsMs += p.OnMainsMs
			q.OnBatteryMs += p.OnBatteryMs
			if q.Batteries == nil { // the day's own report after the restart is the later
				q.Batteries = slices.Clone(p.Batteries)
			}
		}
	}
}

// Dirty gives the dates whose sums changed since its last call (to be kept, Store.Save), in order.
func (g *Gatherer) Dirty() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	dates := slices.Sorted(maps.Keys(g.dirty))
	clear(g.dirty)
	return dates
}

// MarkDirty marks a date to be kept again (its keeping failed).
func (g *Gatherer) MarkDirty(date string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dirty[date] = true
}

// Forget drops the sums of the dates before date (sent, or past the days kept).
func (g *Gatherer) Forget(before string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k := range g.days {
		if k.date < before {
			delete(g.days, k)
		}
	}
	for date := range g.marks {
		if date < before {
			delete(g.marks, date)
		}
	}
}

// UserPath writes a path in the account's profile folder as %USERPROFILE%\…, so a program's path doesn't name the
// account (profile is its folder, e.g. C:\Users\jan).
func UserPath(path, profile string) string {
	profile = strings.TrimRight(profile, `\`)
	if profile == "" || len(path) <= len(profile) || path[len(profile)] != '\\' ||
		!strings.EqualFold(path[:len(profile)], profile) {
		return path
	}
	return `%USERPROFILE%` + path[len(profile):]
}

// Wire is the day as the server takes it (agentproto.ActivitySend, part 44c-2): its sums, its marks left out (they
// are the computer's own), fitted to the call's limits (agentproto.NormalActivityDay).
func (d Day) Wire() agentproto.ActivityDay {
	w := agentproto.ActivityDay{Date: d.Date, Employee: d.Employee, ActiveMs: d.ActiveMs, HoursMs: d.HoursMs,
		OtherPrograms: d.OtherPrograms, OtherTitles: d.OtherTitles, NotGathered: d.NotGathered, OtherStarted: d.OtherStarted,
		OtherPrints:  agentproto.ActivityPrints{Jobs: d.OtherPrints.Jobs, Pages: d.OtherPrints.Pages},
		OtherNetwork: agentproto.ActivityNetwork{SentBytes: d.OtherNetwork.SentBytes, RecvBytes: d.OtherNetwork.RecvBytes}}
	for _, p := range d.Programs {
		w.Programs = append(w.Programs, agentproto.ActivityProgram{Program: p.Program, Name: p.Name, Kind: p.Kind, App: p.App, Ms: p.Ms})
	}
	for _, t := range d.Titles {
		w.Titles = append(w.Titles, agentproto.ActivityTitle{Browser: t.Browser, Title: t.Title, Ms: t.Ms})
	}
	for _, s := range d.Started {
		w.Started = append(w.Started, agentproto.ActivityStarted{Program: s.Program, Windows: s.Windows, Count: s.Count})
	}
	for _, p := range d.Prints {
		w.Prints = append(w.Prints, agentproto.ActivityPrints{Printer: p.Printer, Jobs: p.Jobs, Pages: p.Pages})
	}
	for _, n := range d.Network {
		w.Network = append(w.Network, agentproto.ActivityNetwork{Program: n.Program, SentBytes: n.SentBytes, RecvBytes: n.RecvBytes})
	}
	if p := d.Power; p != nil {
		w.Power = &agentproto.ActivityPower{Sleeps: p.Sleeps, Hibernations: p.Hibernations, SleptMs: p.SleptMs,
			OnMainsMs: p.OnMainsMs, OnBatteryMs: p.OnBatteryMs}
		for _, b := range p.Batteries {
			w.Power.Batteries = append(w.Power.Batteries, agentproto.ActivityBattery{Name: b.Name, DesignMWh: b.DesignMWh,
				FullMWh: b.FullMWh, Cycles: b.Cycles})
		}
	}
	return agentproto.NormalActivityDay(w)
}
