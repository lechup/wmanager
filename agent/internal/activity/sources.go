package activity

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The sources besides the helpers' samples (docs/v1.5.md, "What a computer gathers"): Windows' own logs, read by the
// service as SYSTEM. Only what falls in the periods gathering was on counts: a log may hold older events, of a policy
// that turned their auditing on before.

// Period is a stretch gathering was on, from From to To (To zero: on still).
type Period struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to,omitzero"`
}

// Periods are the stretches gathering was on, oldest first, the last one open while it is on.
type Periods []Period

// On tells whether gathering is on: the last period open.
func (p Periods) On() bool { return len(p) > 0 && p[len(p)-1].To.IsZero() }

// Covers tells whether gathering was on at t.
func (p Periods) Covers(t time.Time) bool {
	for _, x := range p {
		if !t.Before(x.From) && (x.To.IsZero() || t.Before(x.To)) {
			return true
		}
	}
	return false
}

// Clip gives the parts of from to to the periods cover (an open period up to to).
func (p Periods) Clip(from, to time.Time) []Period {
	var out []Period
	for _, x := range p {
		f, t := x.From, to
		if !x.To.IsZero() && x.To.Before(t) {
			t = x.To
		}
		if from.After(f) {
			f = from
		}
		if f.Before(t) {
			out = append(out, Period{From: f, To: t})
		}
	}
	return out
}

// Turn opens a period at at when on and none is open, or closes the open one at at when off. A period a clock set
// back closes before its start covers nothing, and goes.
func (p *Periods) Turn(on bool, at time.Time) {
	at = at.Round(0)
	switch {
	case on && !p.On():
		*p = append(*p, Period{From: at})
	case !on && p.On():
		last := &(*p)[len(*p)-1]
		if last.To = at; !last.To.After(last.From) {
			*p = (*p)[:len(*p)-1]
		}
	}
}

// KeepPeriods is how long a closed period is kept: past the oldest a source reads back (SRUM's 30 days, part 44b-4).
const KeepPeriods = 60 * 24 * time.Hour

// Prune drops the periods closed before before.
func (p *Periods) Prune(before time.Time) {
	out := (*p)[:0]
	for _, x := range *p {
		if x.To.IsZero() || !x.To.Before(before) {
			out = append(out, x)
		}
	}
	*p = out
}

// Sources is what the service keeps of the sources: the periods, each log's bookmark (the last record read), and
// Windows' settings as it found them the first time it set them, to set them back when gathering stops.
type Sources struct {
	Periods   Periods          `json:"periods"`
	Bookmarks map[string]int64 `json:"bookmarks,omitempty"`
	Found     *Found           `json:"found,omitempty"`
	// Unread: a period closed whose events aren't all read yet; read on until a read comes to the logs' newest
	Unread bool `json:"unread,omitempty"`
	// Cleared are the service's own clears of the PrintService log, those of the last KeepCleared: Windows writes each
	// in the System log, which the security events leave out (part 44b-2), however long they wait to be read
	Cleared []time.Time `json:"cleared,omitempty"`
	// SRUM's network (part 44b-4): its rows up to NetworkTo decided, counted or not (a read takes those after it);
	// the tries toward a target (NetworkFor): the last one's time and how many, a try counted before it is made
	NetworkTo    time.Time `json:"network_to,omitempty"`
	NetworkFor   time.Time `json:"network_for,omitempty"`
	NetworkTried time.Time `json:"network_tried,omitempty"`
	NetworkTries int       `json:"network_tries,omitempty"`
}

// SRUM's network's reads (part 44b-4): toward a target, the time its rows are to be decided up to (the computer's
// midnight while gathering is on, a period's end while off), from NetworkFrom after it (the margin and SRUM's hourly
// writes past it), NetworkRetry apart, at most
// NetworkTries times (failing, falling short or the service ending in one); each read decides the rows up to its
// copy's newest but NetworkMargin (a copy without the database's logs may lack its last writes' rows, there the next
// time: trial 70's review).
const (
	NetworkFrom   = 4 * time.Hour
	NetworkRetry  = time.Hour
	NetworkTries  = 3
	NetworkMargin = 2 * time.Hour
)

// NetworkTarget is the time SRUM's rows are to be decided up to at now (in the computer's zone): zero for none.
func (s *Sources) NetworkTarget(now time.Time) time.Time {
	if s.Periods.On() {
		return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	}
	if len(s.Periods) == 0 {
		return time.Time{}
	}
	return s.Periods[len(s.Periods)-1].To
}

// NetworkFloor is the time SRUM's rows up to are decided: none before the periods counts.
func (s *Sources) NetworkFloor() time.Time {
	if len(s.Periods) > 0 && s.Periods[0].From.After(s.NetworkTo) {
		return s.Periods[0].From
	}
	return s.NetworkTo
}

// NetworkDue tells SRUM's network is to be read at now.
func (s *Sources) NetworkDue(now time.Time) bool {
	target := s.NetworkTarget(now)
	if target.IsZero() || !s.NetworkFloor().Before(target) || now.Before(target.Add(NetworkFrom)) {
		return false
	}
	return !s.NetworkFor.Equal(target) || s.NetworkTries < NetworkTries && now.Sub(s.NetworkTried) >= NetworkRetry
}

// NetworkTry counts a read's try, before it is made.
func (s *Sources) NetworkTry(now time.Time) {
	if t := s.NetworkTarget(now); !s.NetworkFor.Equal(t) {
		s.NetworkFor, s.NetworkTries = t, 0
	}
	s.NetworkTried = now
	s.NetworkTries++
}

// NetworkCut is the time a read of SRUM's decides its rows up to: its copy's newest row's but NetworkMargin, at
// most its copy's time's (a clock once set ahead) but NetworkMargin, before the oldest row it didn't keep (past its
// most); with no network table, its copy's time's but NetworkMargin (a row written later is newer).
func NetworkCut(copied, newest, overAt time.Time, noTable bool) time.Time {
	cut := newest.Add(-NetworkMargin)
	if limit := copied.Add(-NetworkMargin); noTable || cut.After(limit) {
		cut = limit
	}
	if !overAt.IsZero() && !cut.Before(overAt) {
		cut = overAt.Add(-time.Millisecond)
	}
	return cut
}

// NetworkCounts tells a row of SRUM's at at is counted in a read deciding the rows up to cut: after the floor, up to
// cut, its hour (SRUM's rows are about an hour's) in a period, from keptFrom (the first of the days kept).
func (s *Sources) NetworkCounts(at, cut, keptFrom time.Time) bool {
	return at.After(s.NetworkFloor()) && !at.After(cut) && !at.Before(keptFrom) && s.Periods.Covers(at) &&
		s.Periods.Covers(at.Add(-time.Hour))
}

// KeepCleared is how long the service's own clears are kept: the security events read later (a computer without its
// server for weeks) still leave them out.
const KeepCleared = KeepPeriods

// PruneCleared leaves the clears from before out.
func PruneCleared(c []time.Time, before time.Time) []time.Time {
	return slices.DeleteFunc(c, func(t time.Time) bool { return t.Before(before) })
}

// PrintLogOwed tells the PrintService log turned on by the service itself, so cleared once read and before it is set
// back off: until then the settings as found are kept.
func (s *Sources) PrintLogOwed() bool {
	return s.Found != nil && s.Found.PrintLog != nil && !*s.Found.PrintLog
}

// Found is Windows' settings as the service found them, before it set them.
type Found struct {
	ProcessAudit    uint32 `json:"process_audit"`       // the audit of process creation: success 1, failure 2
	SecurityMaxSize uint64 `json:"security_max_size"`   // the Security log's largest size, in bytes
	PrintLog        *bool  `json:"print_log,omitempty"` // the PrintService's operational log on; nil: not read yet
}

func (st Store) sourcesPath() string { return filepath.Join(st.Dir, "sources.json") }

// LoadSources reads what is kept of the sources (none yet: empty).
func (st Store) LoadSources() (Sources, error) {
	var s Sources
	b, err := os.ReadFile(st.sourcesPath())
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return Sources{}, fmt.Errorf("%s: %w", st.sourcesPath(), err)
	}
	return s, nil
}

// SaveSources keeps it.
func (st Store) SaveSources(s Sources) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return st.write(st.sourcesPath(), b)
}

// Resume is where a log's read goes on from its bookmark mark (known: there is one; none: read the log from its
// first record, as the periods drop what falls outside them), the log's oldest and newest records given (both 0 when
// it is empty): the records after after are read; lost counts the records gone unread (rolled over or cleared), -1
// when not known (the log made anew: its newest record before the bookmark). Windows goes on numbering a cleared
// log's records.
func Resume(mark int64, known bool, oldest, newest int64) (after, lost int64) {
	switch {
	case !known:
		return 0, 0
	case newest == 0:
		return mark, 0
	case newest < mark:
		return 0, -1
	case oldest > mark+1:
		return mark, oldest - mark - 1
	}
	return mark, 0
}

// Event is an event of a Windows log as the service reads it (its XML, as EvtRender gives it).
type Event struct {
	ID       uint32
	Record   int64
	At       time.Time
	Provider string
	User     string            // the System part's UserID, a SID, when it has one
	Data     map[string]string // EventData's named items, or UserData's (an event of its own shape)
}

// MaxEventXML is the most of an event's XML read: a path's longest (32,767 UTF-16 units) fits, in any script.
const MaxEventXML = 256 << 10

// xmlChar tells a character XML allows.
func xmlChar(r rune) bool {
	return r == 0x09 || r == 0x0A || r == 0x0D || r >= 0x20 && r <= 0xD7FF || r >= 0xE000 && r <= 0xFFFD ||
		r >= 0x10000 && r <= 0x10FFFF
}

// charRef is a character reference in XML.
var charRef = regexp.MustCompile(`&#(?:x([0-9A-Fa-f]{1,8})|([0-9]{1,10}));`)

// ParseEvent reads an event's XML. A character XML doesn't allow (U+FFFE, U+FFFF, a control character, which a
// file's or a computer's name may have), as itself or as a reference, is read as U+FFFD: such a name doesn't keep
// its event from being read.
func ParseEvent(b []byte) (Event, error) {
	if len(b) > MaxEventXML {
		return Event{}, fmt.Errorf("an event of %d bytes", len(b))
	}
	b = bytes.Map(func(r rune) rune {
		if xmlChar(r) {
			return r
		}
		return '\uFFFD'
	}, bytes.ToValidUTF8(b, []byte("\uFFFD")))
	b = charRef.ReplaceAllFunc(b, func(ref []byte) []byte {
		m := charRef.FindSubmatch(ref)
		var n uint64
		var err error
		if len(m[1]) > 0 {
			n, err = strconv.ParseUint(string(m[1]), 16, 32)
		} else {
			n, err = strconv.ParseUint(string(m[2]), 10, 32)
		}
		if err != nil || !xmlChar(rune(n)) {
			return []byte("\uFFFD")
		}
		return ref
	})
	e := Event{Data: map[string]string{}}
	var at, id, record string
	var path []string
	var name string // EventData's item's Name
	var text strings.Builder
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Event{}, fmt.Errorf("an event: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			text.Reset()
			p := strings.Join(path, "/")
			for _, a := range t.Attr {
				switch {
				case p == "Event/System/Provider" && a.Name.Local == "Name":
					e.Provider = a.Value
				case p == "Event/System/TimeCreated" && a.Name.Local == "SystemTime":
					at = a.Value
				case p == "Event/System/Security" && a.Name.Local == "UserID":
					e.User = a.Value
				case p == "Event/EventData/Data" && a.Name.Local == "Name":
					name = a.Value
				}
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			p := strings.Join(path, "/")
			switch {
			case p == "Event/System/EventID":
				id = strings.TrimSpace(text.String())
			case p == "Event/System/EventRecordID":
				record = strings.TrimSpace(text.String())
			case p == "Event/EventData/Data":
				if name != "" {
					e.Data[name] = text.String()
				}
				name = ""
			case len(path) == 4 && path[0] == "Event" && path[1] == "UserData":
				e.Data[path[3]] = text.String()
			}
			path = path[:len(path)-1]
			text.Reset()
		}
	}
	n, err := strconv.ParseUint(id, 10, 32)
	if err != nil {
		return Event{}, fmt.Errorf("an event's id %q", id)
	}
	e.ID = uint32(n)
	if e.Record, err = strconv.ParseInt(record, 10, 64); err != nil {
		return Event{}, fmt.Errorf("an event's record %q", record)
	}
	if e.At, err = time.Parse(time.RFC3339Nano, at); err != nil {
		return Event{}, fmt.Errorf("an event's time %q", at)
	}
	return e, nil
}

// RecordOf is an event's record's number, read from its XML alone (the log's ends: none of its other parts keeps
// it from being read).
func RecordOf(b []byte) (int64, error) {
	_, rest, ok := bytes.Cut(b, []byte("<EventRecordID>"))
	if ok {
		var n []byte
		if n, _, ok = bytes.Cut(rest, []byte("</EventRecordID>")); ok {
			if r, err := strconv.ParseInt(string(bytes.TrimSpace(n)), 10, 64); err == nil && r > 0 {
				return r, nil
			}
		}
	}
	return 0, errors.New("an event without its record's number")
}

// The audit's event of a process created, and its provider
const (
	EventStarted   = 4688
	SecurityAudits = "Microsoft-Windows-Security-Auditing"
)

// A print's event (the PrintService's operational log), and its provider
const (
	EventPrinted  = 307
	PrintProvider = "Microsoft-Windows-PrintService"
	PrintLog      = "Microsoft-Windows-PrintService/Operational"
)

// PrintedOf is a print's account (its SID, the event's user), printer and pages (Param5 and Param8, trial 57); the
// document's name (Param2) and the port (Param6, which may be a file's path) aren't taken.
func PrintedOf(e Event) (sid, printer string, pages int64, ok bool) {
	if e.ID != EventPrinted || e.Provider != PrintProvider || !strings.HasPrefix(e.User, "S-1-") {
		return "", "", 0, false
	}
	printer = fit(strings.TrimSpace(e.Data["Param5"]), MaxTitle)
	if printer == "" {
		return "", "", 0, false
	}
	pages, err := strconv.ParseInt(strings.TrimSpace(e.Data["Param8"]), 10, 64)
	if err != nil || pages < 0 {
		pages = 0 // a job whose pages Windows didn't count still counts
	}
	return e.User, printer, pages, true
}

// StartedOf is a process creation's program, and the SID of the account it runs for: the target's where the event
// names one (a program Windows started for the person: the computer's account the subject, the person the target),
// else the subject's (one the person started; the target the null SID); trial 55.
func StartedOf(e Event) (sid, program string, ok bool) {
	if e.ID != EventStarted || e.Provider != SecurityAudits {
		return "", "", false
	}
	sid = e.Data["TargetUserSid"]
	if sid == "" || sid == "S-1-0-0" {
		sid = e.Data["SubjectUserSid"]
	}
	program = e.Data["NewProcessName"]
	if program == "" || !strings.HasPrefix(sid, "S-1-") || sid == "S-1-0-0" {
		return "", "", false
	}
	return sid, program, true
}

// WindowsOwn tells a program under Windows' folder (dir, e.g. C:\Windows), its system packages (SystemApps) among
// them: Windows' own, counted apart from the person's programs.
func WindowsOwn(program, dir string) bool {
	dir = strings.TrimRight(dir, `\`)
	return dir != "" && len(program) > len(dir) && program[len(dir)] == '\\' && strings.EqualFold(program[:len(dir)], dir)
}

// The power's (part 44b-3): Windows' event of a return from sleep or hibernation, in the System log.
const (
	EventWoke     = 1
	PowerProvider = "Microsoft-Windows-Power-Troubleshooter"
	SystemLog     = "System"
)

// MaxSleep is the longest a sleep is taken to be: one longer is a clock set wrong.
const MaxSleep = 60 * 24 * time.Hour

// SleptOf reads a return from sleep: from when to when the computer slept, and whether it hibernated (state S4).
func SleptOf(e Event) (from, to time.Time, hibernated, ok bool) {
	if e.ID != EventWoke || e.Provider != PowerProvider {
		return
	}
	from, err1 := time.Parse(time.RFC3339Nano, strings.TrimSpace(e.Data["SleepTime"]))
	to, err2 := time.Parse(time.RFC3339Nano, strings.TrimSpace(e.Data["WakeTime"]))
	if err1 != nil || err2 != nil || !to.After(from) || to.Sub(from) > MaxSleep {
		return time.Time{}, time.Time{}, false, false
	}
	return from, to, strings.TrimSpace(e.Data["TargetState"]) == "5", true
}

// Windows' event of a boot's type (Kernel-Boot 27): 0 a cold boot, 1 Fast Startup's (a shutdown that hibernated
// Windows' own session), 2 a resume from hibernation (trial 69).
const (
	EventBoot    = 27
	BootProvider = "Microsoft-Windows-Kernel-Boot"
)

// FastStartup tells a boot of Fast Startup's: the time before it was the computer off, not a hibernation.
func FastStartup(e Event) bool {
	return e.ID == EventBoot && e.Provider == BootProvider && strings.TrimSpace(e.Data["BootType"]) == "1"
}

// The battery report (powercfg /batteryreport /xml): its time, its stretches active, its batteries.
type BatteryReport struct {
	Scan      time.Time
	Stretches []Stretch // active, in order
	Batteries []Battery
}

// Stretch is a stretch of the computer active, on battery or on the mains.
type Stretch struct {
	From, To  time.Time
	OnBattery bool
}

// MaxReport is the largest battery report read; MaxBatteries the most batteries taken from it.
const (
	MaxReport    = 8 << 20
	MaxBatteries = 4
)

// ParseBatteryReport reads a battery report's XML: its recent usage's active stretches (each entry's from its time,
// its length in 100 ns, up to the report's time), and its batteries.
func ParseBatteryReport(b []byte) (BatteryReport, error) {
	if len(b) > MaxReport {
		return BatteryReport{}, fmt.Errorf("a battery report of %d bytes", len(b))
	}
	var x struct {
		Scan      string `xml:"ReportInformation>ScanTime"`
		Batteries []struct {
			ID     string `xml:"Id"`
			Design string `xml:"DesignCapacity"`
			Full   string `xml:"FullChargeCapacity"`
			Cycles string `xml:"CycleCount"`
		} `xml:"Batteries>Battery"`
		Usage []struct {
			At       string `xml:"Timestamp,attr"`
			Duration string `xml:"Duration,attr"`
			Ac       string `xml:"Ac,attr"`
			Type     string `xml:"EntryType,attr"`
		} `xml:"RecentUsage>UsageEntry"`
	}
	if err := xml.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &x); err != nil {
		return BatteryReport{}, fmt.Errorf("the battery report: %w", err)
	}
	var r BatteryReport
	var err error
	if r.Scan, err = time.Parse(time.RFC3339, strings.TrimSpace(x.Scan)); err != nil {
		return BatteryReport{}, fmt.Errorf("the battery report's time: %w", err)
	}
	for _, u := range x.Usage {
		if u.Type != "Active" {
			continue
		}
		from, err := time.Parse(time.RFC3339, strings.TrimSpace(u.At))
		ticks, err2 := strconv.ParseInt(strings.TrimSpace(u.Duration), 10, 64)
		if err != nil || err2 != nil || ticks <= 0 || from.After(r.Scan) {
			continue
		}
		to := r.Scan
		if ticks < int64(r.Scan.Sub(from)/100) {
			to = from.Add(time.Duration(ticks) * 100)
		}
		r.Stretches = append(r.Stretches, Stretch{From: from, To: to, OnBattery: strings.TrimSpace(u.Ac) == "0"})
	}
	slices.SortStableFunc(r.Stretches, func(a, b Stretch) int { return a.From.Compare(b.From) })
	num := func(s string) int64 {
		n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil || n < 0 {
			return 0
		}
		return n
	}
	for _, bt := range x.Batteries {
		if len(r.Batteries) == MaxBatteries {
			break
		}
		r.Batteries = append(r.Batteries, Battery{Name: fit(strings.TrimSpace(bt.ID), MaxTitle), DesignMWh: num(bt.Design),
			FullMWh: num(bt.Full), Cycles: num(bt.Cycles)})
	}
	return r, nil
}

// SRUM's (part 44b-4): Windows' System Resource Usage Monitor's database, its network table's rows per hour,
// program and account (trial 56).
const (
	SrumNetwork = "{973F5D5C-1D90-4944-BE8E-24B94231A174}" // the network usage table
	SrumIDs     = "SruDbIdMapTable"                        // the ids' map: programs, services, accounts
	SrumIDSid   = 3                                        // an id that is an account's SID
)

// SrumProgram tells a program of SRUM's id map by its path, a volume's device path (\device\harddiskvolume3\…) given
// by its drive (devices: each volume's device path, lower case, to its drive, "C:"); false for a service's name or a
// Store package's, which aren't a person's (trial 56).
func SrumProgram(app string, devices map[string]string) (string, bool) {
	app = strings.TrimSpace(app)
	if len(app) >= 3 && app[1] == ':' && app[2] == '\\' {
		return fit(app, MaxTitle), true
	}
	if !strings.HasPrefix(strings.ToLower(app), `\device\`) {
		return "", false
	}
	rest := app[len(`\device\`):]
	i := strings.IndexByte(rest, '\\')
	if i < 0 {
		return "", false
	}
	drive, ok := devices[strings.ToLower(`\device\`+rest[:i])]
	if !ok {
		return fit(app, MaxTitle), true // a volume without a drive: its device path
	}
	return fit(drive+rest[i:], MaxTitle), true
}

// OLEDate is an OLE automation date's time (days since 1899-12-30, a double), SRUM's rows' times, UTC.
func OLEDate(d float64) time.Time {
	if math.IsNaN(d) || d < 0 || d > 2958465 { // past 9999-12-31: not a time
		return time.Time{}
	}
	return time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC).Add(time.Duration(d * 24 * float64(time.Hour))).Round(time.Millisecond)
}
