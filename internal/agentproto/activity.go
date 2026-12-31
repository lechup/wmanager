package agentproto

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The statistics of the computers' use (v1.5, requirement 44; docs/v1.5.md, "How it reaches the server"): a
// computer gives the server each day it summed, one a call, a person's day on it or its own (its power); given again
// whole whenever it changed since (a late source's), the server keeping the newest made (Rev).

// The limits of a day as the server keeps it (NormalActivityDay fits a day to them: the agent before it gives one, the
// server as it takes one).
const (
	MaxActivityPrograms  = 500  // the programs in the foreground, the programs started, the network's programs
	MaxActivityTitles    = 500  // the browsers' page titles
	MaxActivityPrinters  = 100  // the printers
	MaxActivityBatteries = 4    // the batteries
	MaxActivityPath      = 1040 // characters of a program's path (its profile's folder written %USERPROFILE%)
	MaxActivityText      = 200  // characters of a name, a page title, a site opened as an app, a printer, a battery
	MaxActivityBrowser   = 64   // characters of a browser's file name
	// ActivityKeep is how long the server keeps a person's day (and a computer's): an older one it doesn't take
	ActivityKeep = 90 * 24 * time.Hour
	// MaxActivityBody is the largest call (a day at its limits, each text of 4-byte characters), MaxActivityTokens the
	// most JSON tokens it has (a program's 12, a page title's, a program started's, a printer's, a network's 8)
	MaxActivityBody   = 8 << 20
	MaxActivityTokens = 1000 + 12*MaxActivityPrograms + 8*(MaxActivityTitles+2*MaxActivityPrograms+MaxActivityPrinters+2)
)

// The kinds of a foreground window without a program's path (agent/internal/activity's Sample).
var ActivityKinds = map[string]bool{"": true, "store": true, "elevated": true, "none": true}

// ActivitySend is a computer's call: a day, and when the computer made the call (Unix milliseconds): the server
// keeps a day made later over one made before, whatever the order they reach it in.
type ActivitySend struct {
	Rev int64       `json:"rev"`
	Day ActivityDay `json:"day"`
}

// ActivityDay is a person's day on the computer (Employee their id on the company's list, 32 hex), its times in
// milliseconds; or the computer's own (Employee empty), its power only.
type ActivityDay struct {
	Date          string            `json:"date"` // the computer's day, YYYY-MM-DD
	Employee      string            `json:"employee"`
	ActiveMs      int64             `json:"active_ms"`
	HoursMs       [24]int64         `json:"hours_ms"` // per hour of the day by the computer's clock
	Programs      []ActivityProgram `json:"programs"`
	OtherPrograms int64             `json:"other_programs_ms"`
	Titles        []ActivityTitle   `json:"titles"`
	OtherTitles   int64             `json:"other_titles_ms"`
	NotGathered   int64             `json:"not_gathered_ms"`
	Started       []ActivityStarted `json:"started"`
	OtherStarted  int64             `json:"other_started"`
	Prints        []ActivityPrints  `json:"prints"`
	OtherPrints   ActivityPrints    `json:"other_prints"` // Printer empty
	Network       []ActivityNetwork `json:"network"`
	OtherNetwork  ActivityNetwork   `json:"other_network"` // Program empty
	Power         *ActivityPower    `json:"power,omitempty"`
}

// ActivityProgram is the active time with a program in the foreground.
type ActivityProgram struct {
	Program string `json:"program"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	App     string `json:"app"`
	Ms      int64  `json:"ms"`
}

// ActivityTitle is the active time with a browser's page in the foreground.
type ActivityTitle struct {
	Browser string `json:"browser"`
	Title   string `json:"title"`
	Ms      int64  `json:"ms"`
}

// ActivityStarted is a program started for the person, how often.
type ActivityStarted struct {
	Program string `json:"program"`
	Windows bool   `json:"windows"`
	Count   int64  `json:"count"`
}

// ActivityPrints is the person's prints on a printer.
type ActivityPrints struct {
	Printer string `json:"printer"`
	Jobs    int64  `json:"jobs"`
	Pages   int64  `json:"pages"`
}

// ActivityNetwork is a program's network, the bytes sent and received.
type ActivityNetwork struct {
	Program   string `json:"program"`
	SentBytes int64  `json:"sent_bytes"`
	RecvBytes int64  `json:"recv_bytes"`
}

// ActivityPower is the computer's day of power and battery.
type ActivityPower struct {
	Sleeps       int64             `json:"sleeps"`
	Hibernations int64             `json:"hibernations"`
	SleptMs      int64             `json:"slept_ms"`
	OnMainsMs    int64             `json:"on_mains_ms"`
	OnBatteryMs  int64             `json:"on_battery_ms"`
	Batteries    []ActivityBattery `json:"batteries,omitempty"`
}

// ActivityBattery is a battery as the battery report gives it.
type ActivityBattery struct {
	Name      string `json:"name"`
	DesignMWh int64  `json:"design_mwh"`
	FullMWh   int64  `json:"full_mwh"`
	Cycles    int64  `json:"cycles"`
}

var activityEmployee = regexp.MustCompile(`^[0-9a-f]{32}$`)

// The largest counts a day holds: a day is at most 25 hours (the change of the clocks), an hour's active time counted
// twice in its repeated hour; the counts and bytes bounded far above a day's
const (
	dayMs       = 25 * int64(time.Hour/time.Millisecond)
	hourMs      = 2 * int64(time.Hour/time.Millisecond)
	maxCount    = 10_000_000
	maxBytes    = 1 << 50
	maxCapacity = 10_000_000 // mWh
)

// NormalActivityDay is a day fitted to the limits: each text without its control characters and invalid UTF-8, cut
// to its length; an item whose counts are out of their bounds, or that names nothing, left out; a list past its most
// cut; the day's own times and counts (its active time, each hour's, the time not gathered, the others', the power's)
// brought within their bounds. So an odd program (a path with a control character in it, a battery's count past
// reason), or a time counted past the day's (a person's not gathered time in two sessions at once), doesn't cost the
// day: CheckActivityDay refuses only its date, its employee, a computer's own day holding more than its power or a
// person's holding power.
func NormalActivityDay(d ActivityDay) ActivityDay {
	var programs []ActivityProgram
	for _, p := range d.Programs {
		p.Program, p.Name, p.App = ActivityFit(p.Program, MaxActivityPath), ActivityFit(p.Name, MaxActivityText), ActivityFit(p.App, MaxActivityText)
		if ActivityKinds[p.Kind] && between(p.Ms, dayMs) && (p.Program != "" || p.Kind != "") {
			programs = append(programs, p)
		}
	}
	var titles []ActivityTitle
	for _, t := range d.Titles {
		t.Browser, t.Title = ActivityFit(t.Browser, MaxActivityBrowser), ActivityFit(t.Title, MaxActivityText)
		if t.Browser != "" && between(t.Ms, dayMs) {
			titles = append(titles, t)
		}
	}
	var started []ActivityStarted
	for _, s := range d.Started {
		s.Program = ActivityFit(s.Program, MaxActivityPath)
		if s.Program != "" && between(s.Count, maxCount) {
			started = append(started, s)
		}
	}
	var prints []ActivityPrints
	for _, p := range d.Prints {
		p.Printer = ActivityFit(p.Printer, MaxActivityText)
		if p.Printer != "" && between(p.Jobs, maxCount) && between(p.Pages, maxCount) {
			prints = append(prints, p)
		}
	}
	var network []ActivityNetwork
	for _, n := range d.Network {
		n.Program = ActivityFit(n.Program, MaxActivityPath)
		if n.Program != "" && between(n.SentBytes, maxBytes) && between(n.RecvBytes, maxBytes) {
			network = append(network, n)
		}
	}
	d.Programs, d.Titles, d.Started = programs[:min(len(programs), MaxActivityPrograms)], titles[:min(len(titles), MaxActivityTitles)],
		started[:min(len(started), MaxActivityPrograms)]
	d.Prints, d.Network = prints[:min(len(prints), MaxActivityPrinters)], network[:min(len(network), MaxActivityPrograms)]
	if d.OtherPrints.Printer = ""; !between(d.OtherPrints.Jobs, maxCount) || !between(d.OtherPrints.Pages, maxCount) {
		d.OtherPrints = ActivityPrints{}
	}
	if d.OtherNetwork.Program = ""; !between(d.OtherNetwork.SentBytes, maxBytes) || !between(d.OtherNetwork.RecvBytes, maxBytes) {
		d.OtherNetwork = ActivityNetwork{}
	}
	d.ActiveMs, d.NotGathered = within(d.ActiveMs, dayMs), within(d.NotGathered, dayMs)
	d.OtherPrograms, d.OtherTitles, d.OtherStarted = within(d.OtherPrograms, dayMs), within(d.OtherTitles, dayMs), within(d.OtherStarted, maxCount)
	for i, h := range d.HoursMs {
		d.HoursMs[i] = within(h, hourMs)
	}
	if d.Power != nil {
		p := *d.Power
		p.Sleeps, p.Hibernations = within(p.Sleeps, maxCount), within(p.Hibernations, maxCount)
		p.SleptMs, p.OnMainsMs, p.OnBatteryMs = within(p.SleptMs, dayMs), within(p.OnMainsMs, dayMs), within(p.OnBatteryMs, dayMs)
		p.Batteries = nil
		for _, b := range d.Power.Batteries {
			b.Name = ActivityFit(b.Name, MaxActivityText)
			if between(b.DesignMWh, maxCapacity) && between(b.FullMWh, maxCapacity) && between(b.Cycles, maxCount) {
				p.Batteries = append(p.Batteries, b)
			}
		}
		p.Batteries = p.Batteries[:min(len(p.Batteries), MaxActivityBatteries)]
		d.Power = &p
	}
	return d
}

// ActivityFit is a text without its control characters and invalid UTF-8, cut to most characters.
func ActivityFit(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if utf8.RuneCountInString(s) > most {
		s = string([]rune(s)[:most])
	}
	return s
}

// ErrActivityOld is a day older than the server keeps (ActivityKeep): not taken, nothing wrong with it.
var ErrActivityOld = errors.New("a day older than the server keeps")

// CheckActivityDay checks a day as the server takes it at now: its date (at most a day after now's, ErrActivityOld
// for one before ActivityKeep), its employee, each count and text within the limits, a computer's own day with its
// power only and a person's without.
func CheckActivityDay(d ActivityDay, now time.Time) error {
	date, err := time.Parse(time.DateOnly, d.Date)
	if err != nil || date.Format(time.DateOnly) != d.Date {
		return errors.New("a date is YYYY-MM-DD")
	}
	today := now.UTC().Truncate(24 * time.Hour)
	if date.After(today.Add(24 * time.Hour)) {
		return errors.New("a day after the server's tomorrow")
	}
	if date.Before(today.Add(-ActivityKeep)) {
		return ErrActivityOld
	}
	if d.Employee == "" {
		if d.Power == nil || d.ActiveMs != 0 || d.HoursMs != [24]int64{} || len(d.Programs)+len(d.Titles)+len(d.Started)+
			len(d.Prints)+len(d.Network) != 0 || d.OtherPrograms != 0 || d.OtherTitles != 0 || d.NotGathered != 0 ||
			d.OtherStarted != 0 || d.OtherPrints != (ActivityPrints{}) || d.OtherNetwork != (ActivityNetwork{}) {
			return errors.New("a computer's own day holds its power only")
		}
		return checkPower(*d.Power)
	}
	if !activityEmployee.MatchString(d.Employee) {
		return errors.New("an employee is 32 lower-case hex")
	}
	if d.Power != nil {
		return errors.New("a person's day holds no power")
	}
	if !between(d.ActiveMs, dayMs) || !between(d.NotGathered, dayMs) || !between(d.OtherPrograms, dayMs) ||
		!between(d.OtherTitles, dayMs) || !between(d.OtherStarted, maxCount) {
		return errors.New("a day's time or count out of its bounds")
	}
	for _, h := range d.HoursMs {
		if !between(h, hourMs) {
			return errors.New("an hour's active time out of its bounds")
		}
	}
	if len(d.Programs) > MaxActivityPrograms || len(d.Titles) > MaxActivityTitles || len(d.Started) > MaxActivityPrograms ||
		len(d.Prints) > MaxActivityPrinters || len(d.Network) > MaxActivityPrograms {
		return errors.New("more of a kind than a day holds")
	}
	for i, p := range d.Programs {
		if !ActivityKinds[p.Kind] || !ActivityText(p.Program, MaxActivityPath) || !ActivityText(p.Name, MaxActivityText) ||
			!ActivityText(p.App, MaxActivityText) || !between(p.Ms, dayMs) || p.Program == "" && p.Kind == "" {
			return fmt.Errorf("program #%d", i+1)
		}
	}
	for i, t := range d.Titles {
		if !ActivityText(t.Browser, MaxActivityBrowser) || t.Browser == "" || !ActivityText(t.Title, MaxActivityText) ||
			!between(t.Ms, dayMs) {
			return fmt.Errorf("page title #%d", i+1)
		}
	}
	for i, s := range d.Started {
		if !ActivityText(s.Program, MaxActivityPath) || s.Program == "" || !between(s.Count, maxCount) {
			return fmt.Errorf("program started #%d", i+1)
		}
	}
	printsOK := func(p ActivityPrints) bool {
		return ActivityText(p.Printer, MaxActivityText) && between(p.Jobs, maxCount) && between(p.Pages, maxCount)
	}
	for i, p := range d.Prints {
		if !printsOK(p) || p.Printer == "" {
			return fmt.Errorf("printer #%d", i+1)
		}
	}
	if !printsOK(d.OtherPrints) || d.OtherPrints.Printer != "" {
		return errors.New("the other printers")
	}
	networkOK := func(n ActivityNetwork) bool {
		return ActivityText(n.Program, MaxActivityPath) && between(n.SentBytes, maxBytes) && between(n.RecvBytes, maxBytes)
	}
	for i, n := range d.Network {
		if !networkOK(n) || n.Program == "" {
			return fmt.Errorf("network's program #%d", i+1)
		}
	}
	if !networkOK(d.OtherNetwork) || d.OtherNetwork.Program != "" {
		return errors.New("the other network's programs")
	}
	return nil
}

func checkPower(p ActivityPower) error {
	if !between(p.Sleeps, maxCount) || !between(p.Hibernations, maxCount) || !between(p.SleptMs, dayMs) ||
		!between(p.OnMainsMs, dayMs) || !between(p.OnBatteryMs, dayMs) || len(p.Batteries) > MaxActivityBatteries {
		return errors.New("a day's power out of its bounds")
	}
	for i, b := range p.Batteries {
		if !ActivityText(b.Name, MaxActivityText) || !between(b.DesignMWh, maxCapacity) || !between(b.FullMWh, maxCapacity) ||
			!between(b.Cycles, maxCount) {
			return fmt.Errorf("battery #%d", i+1)
		}
	}
	return nil
}

func between(n, most int64) bool { return n >= 0 && n <= most }

// within is n brought within 0 and most.
func within(n, most int64) int64 { return min(max(n, 0), most) }

// ActivityText tells a day's text is valid UTF-8 without control characters, at most most characters.
func ActivityText(s string, most int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= most && !strings.ContainsFunc(s, unicode.IsControl)
}
