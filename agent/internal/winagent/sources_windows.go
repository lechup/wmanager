package winagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/lechup/wmanager/agent/internal/activity"
)

// The sources besides the helpers (part 44b; docs/v1.5.md, "What a computer gathers"): the programs started, the
// Security log's events 4688 once the audit of process creation is on; the prints, the PrintService log's 307 once
// it is on, the log cleared after it is read where the service turned it on. While gathering is on the service sets
// Windows' settings the sources need, again each read where a policy set them back; once it stops, it sets back what
// is still as it set it, as it found it the first time it set it.

// SourcesEvery is how often the sources are read.
const SourcesEvery = 10 * time.Minute

// SecurityLogSize is the Security log's largest size while gathering is on, as Microsoft's security baselines set it
// (196,608 KB): about a thousand processes started an hour fill Windows' 20 MB in a day (trial 55), and the log is
// the computer's own record of its security events too. A larger one is left.
const SecurityLogSize = 196608 << 10

// maxEventsRead is the most events a read of a log takes: the rest the next.
const maxEventsRead = 20000

// The Security log, and its bookmark's name
const securityLog = "Security"

// sources reads the sources and sets Windows' settings, gathering on or off now (Gathering's).
func (a *Activity) sources(now time.Time) {
	s := &a.src
	wasOn := s.Periods.On()
	on := a.Gathering != nil && a.Gathering(now)
	s.Periods.Turn(on, now)
	if wasOn && !on {
		s.Unread = true // its events up to its end read after it, till a read comes to the newest
	}
	s.Periods.Prune(now.Add(-activity.KeepPeriods))
	if on {
		a.setWindows()
	}
	a.people, a.failed = map[string]person{}, map[string]bool{} // this read's
	// The print log the service turned on: read and cleared until it is set back off
	owed := s.PrintLogOwed()
	printsRead := false
	if on || s.Unread || owed {
		started, slept, powered := true, true, true
		if on || s.Unread {
			started, slept = a.readStarted(), a.readSleeps()
			// hourly while on; once more after a period's end, its last hour's stretches (tried a few times)
			if !on || now.Sub(a.powerAt) >= PowerEvery {
				if powered = a.readPower(); !on && !powered {
					a.powerAfter++
					// failing since before the end too (a computer making none): the end not held for it
					powered = a.powerAfter >= powerGiveUp || a.powerFails > a.powerAfter
				}
			}
		}
		printsRead = a.readPrints()
		// Done with a period's end once all are read a while after it (Settle)
		if started && slept && powered && printsRead && !on &&
			(len(s.Periods) == 0 || now.Sub(s.Periods[len(s.Periods)-1].To) >= Settle) {
			s.Unread, a.powerAfter = false, 0
		}
	}
	// The days' sums kept before the bookmark after them (else the bookmark kept later), and the prints counted kept
	// before their events are cleared
	kept := a.save() && a.saveSources() == nil
	if kept {
		a.startNetwork(now) // once a day, and after a period's end till its rows are decided
	}
	emptied := !owed
	if kept && printsRead && owed {
		emptied = a.clearPrints()
	}
	if !on && s.Found != nil {
		// The print log set back off only once emptied: else left on, read and cleared at the next read
		// and still empty once off (a print in the moment between: cleared at the next read, the log quiet then)
		if err := setBack(*s.Found, emptied, a.Log); err != nil {
			a.Log.Warn("the activity: Windows' settings not set back yet", "err", err)
		} else if emptied && (!owed || a.printLogEmpty()) {
			s.Found = nil
		}
		if kept {
			a.saveSources()
		}
	}
}

func (a *Activity) saveSources() error {
	err := a.store.SaveSources(a.src)
	if err != nil {
		a.Log.Warn("the activity: the sources' state not kept", "err", err)
	}
	return err
}

// setWindows turns on the audit of process creation and sets the Security log's size, as they were found kept first.
func (a *Activity) setWindows() {
	audit, err := auditPolicy(auditProcessCreation)
	if err != nil {
		a.Log.Warn("the activity: the audit of process creation not read", "err", err)
		return
	}
	sec, err := readChannel(securityLog)
	if err != nil {
		a.Log.Warn("the activity: the Security log's settings not read", "err", err)
		return
	}
	if a.src.Found == nil {
		if !a.save() { // the sources' state, its bookmark too, kept only after the days' sums
			return
		}
		a.src.Found = &activity.Found{ProcessAudit: audit, SecurityMaxSize: sec.MaxSize}
		if a.saveSources() != nil { // kept before anything is set, or nothing set: what is set is set back
			a.src.Found = nil
			return
		}
		a.Log.Info("the activity: Windows' settings as found", "process_audit", audit, "security_max_size", sec.MaxSize)
	}
	if audit&auditSuccess == 0 {
		if err := setAuditPolicy(auditProcessCreation, audit|auditSuccess); err != nil {
			a.Log.Warn("the activity: the audit of process creation not turned on", "err", err)
		} else {
			a.Log.Info("the activity: the audit of process creation turned on")
		}
	}
	if sec.MaxSize < SecurityLogSize {
		if err := setChannel(securityLog, nil, SecurityLogSize); err != nil {
			a.Log.Warn("the activity: the Security log's size not set", "err", err)
		} else {
			a.Log.Info("the activity: the Security log's size set", "bytes", SecurityLogSize)
		}
	}
	a.setPrintLog()
}

// setPrintLog turns the PrintService's operational log on, as found kept first (a computer without it: nothing).
func (a *Activity) setPrintLog() {
	c, err := readChannel(activity.PrintLog)
	if err != nil {
		if !errors.Is(err, windows.ERROR_EVT_CHANNEL_NOT_FOUND) {
			a.Log.Warn("the activity: the print log's settings not read", "err", err)
		}
		return
	}
	f := a.src.Found
	if f.PrintLog == nil {
		if !a.save() {
			return
		}
		on := c.Enabled
		if f.PrintLog = &on; a.saveSources() != nil {
			f.PrintLog = nil
			return
		}
		a.Log.Info("the activity: the print log as found", "on", on)
	}
	if !c.Enabled {
		on := true
		if err := setChannel(activity.PrintLog, &on, 0); err != nil {
			a.Log.Warn("the activity: the print log not turned on", "err", err)
		} else {
			a.Log.Info("the activity: the print log turned on")
		}
	}
}

// setBack sets back Windows' settings as found, those still as the service set them (another's change since stays).
func setBack(f activity.Found, printLog bool, log *slog.Logger) error {
	var errs []error
	if audit, err := auditPolicy(auditProcessCreation); err != nil {
		errs = append(errs, err)
	} else if f.ProcessAudit&auditSuccess == 0 && audit == f.ProcessAudit|auditSuccess {
		if err := setAuditPolicy(auditProcessCreation, f.ProcessAudit); err != nil {
			errs = append(errs, err)
		} else {
			log.Info("the activity: the audit of process creation set back", "process_audit", f.ProcessAudit)
		}
	}
	if sec, err := readChannel(securityLog); err != nil {
		errs = append(errs, err)
	} else if f.SecurityMaxSize < SecurityLogSize && sec.MaxSize == SecurityLogSize {
		if err := setChannel(securityLog, nil, f.SecurityMaxSize); err != nil {
			errs = append(errs, err)
		} else {
			log.Info("the activity: the Security log's size set back", "bytes", f.SecurityMaxSize)
		}
	}
	if printLog && f.PrintLog != nil && !*f.PrintLog {
		if c, err := readChannel(activity.PrintLog); err != nil {
			if !errors.Is(err, windows.ERROR_EVT_CHANNEL_NOT_FOUND) {
				errs = append(errs, err)
			}
		} else if c.Enabled {
			off := false
			if err := setChannel(activity.PrintLog, &off, 0); err != nil {
				errs = append(errs, err)
			} else {
				log.Info("the activity: the print log set back off")
			}
		}
	}
	return errors.Join(errs...)
}

// NoteSourcesClears notes the print log's clears the gathering kept, as the folder dir keeps them: called before the
// security events are read, which would take them for another's (the gathering's Run notes them again).
func NoteSourcesClears(dir string, log *slog.Logger) {
	s, err := activity.Store{Dir: dir}.LoadSources()
	if err != nil {
		log.Warn("the activity: the sources' state not read, the print log's clears not noted", "err", err)
		return
	}
	noteOwnClears(s.Cleared...)
}

// SetBackSources sets back Windows' settings the gathering set, as the folder dir keeps them (the agent's uninstall,
// part 44e): nothing when it set none.
func SetBackSources(dir string, log *slog.Logger) error {
	st := activity.Store{Dir: dir}
	s, err := st.LoadSources()
	if err != nil || s.Found == nil {
		return err
	}
	var cleared error
	if s.PrintLogOwed() { // the prints not read yet go uncounted: the documents' names don't stay
		cleared = clearLog(activity.PrintLog)
		if cleared == nil { // its own, should the security events be read after
			at := time.Now().Round(0)
			noteOwnClears(at)
			s.Cleared = activity.PruneCleared(append(s.Cleared, at), at.Add(-activity.KeepCleared))
			cleared = st.SaveSources(s) // kept whatever setting back does
		} else if errors.Is(cleared, windows.ERROR_EVT_CHANNEL_NOT_FOUND) {
			cleared = nil
		}
	}
	if err := setBack(*s.Found, true, log); err != nil {
		return errors.Join(cleared, err)
	}
	s.Found = nil
	return errors.Join(cleared, st.SaveSources(s))
}

// person is an account's employee (none: not an employee's) and its profile's folder.
type person struct{ employee, profile string }

// personOf is the account's of a SID: only an account of the computer's own (S-1-5-21-…) may be an employee's; one
// that is gone isn't one.
func personOf(sidText string) (person, error) {
	if !strings.HasPrefix(sidText, "S-1-5-21-") {
		return person{}, nil
	}
	sid, err := windows.StringToSid(sidText)
	if err != nil {
		return person{}, err
	}
	employee, err := employeeOfSID(sid)
	if errors.Is(err, windows.ERROR_NONE_MAPPED) {
		return person{}, nil
	}
	if err != nil || employee == "" {
		return person{}, err
	}
	return person{employee: employee, profile: profileOf(sidText)}, nil
}

// profileOf is an account's profile folder, as Windows keeps it ("" not known).
func profileOf(sid string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid,
		registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, typ, err := k.GetStringValue("ProfileImagePath")
	if err != nil {
		return ""
	}
	if typ == registry.EXPAND_SZ {
		if v, err = registry.ExpandString(v); err != nil {
			return ""
		}
	}
	return v
}

// lookupGiveUp is how many reads in a row an account's lookup may fail before its events are taken as not an
// employee's: till then a read stops at its event, to go on from it the next time.
const lookupGiveUp = 6

// errLookup stops a read at an event whose account couldn't be told.
var errLookup = errors.New("an account not told")

// personOf is the account's of a SID, its lookup failing lookupGiveUp reads in a row taken as not an employee's.
func (a *Activity) personOf(sid string) (person, error) {
	if p, ok := a.people[sid]; ok {
		return p, nil
	}
	p, err := personOf(sid)
	if err != nil {
		if a.lookupFails == nil {
			a.lookupFails = map[string]int{}
		}
		if a.failed == nil {
			a.failed = map[string]bool{}
		}
		if !a.failed[sid] { // a strike a read, however many of its logs had the account
			a.lookupFails[sid]++
		}
		a.failed[sid] = true
		if a.lookupFails[sid] < lookupGiveUp {
			a.Log.Warn("the activity: an account not told: the read goes on from it later", "sid", sid, "err", err)
			return person{}, errLookup
		}
		a.Log.Warn("the activity: an account not told, again: taken as not an employee's", "sid", sid, "err", err)
	}
	delete(a.lookupFails, sid)
	a.people[sid] = p
	return p, nil
}

// readEvents reads a log's events of an id since its bookmark, each handed to count (which takes those of a period
// gathering was on: by its time, or a sleep by its own)
// (an error stops the read before that event, to go on from it the next time): whether the read came to the log's
// newest. A log not on the computer has none.
func (a *Activity) readEvents(log, provider string, id int, count func(e activity.Event) error) bool {
	s := &a.src
	if len(s.Periods) == 0 {
		return true
	}
	mark, known := s.Bookmarks[log]
	oldest, newest, err := logRecords(log)
	if errors.Is(err, windows.ERROR_EVT_CHANNEL_NOT_FOUND) {
		return true
	}
	if err != nil {
		a.Log.Warn("the activity: a log not read", "log", log, "err", err)
		return false
	}
	after, lost := activity.Resume(mark, known, oldest, newest)
	if lost != 0 {
		a.Log.Warn("the activity: a log's records gone before they were read", "log", log, "lost", lost)
	}
	if lost < 0 { // made anew: its numbers from 1 again
		a.g.Renumbered(log, newest)
	}
	// What is older than the first period is left by the log itself: after a long stop, or at the first read
	of := ""
	if provider != "" { // a log many write to (System): its provider's events only
		of = fmt.Sprintf("Provider[@Name='%s'] and ", provider)
	}
	query := fmt.Sprintf("*[System[%s(EventID=%d) and (EventRecordID > %d) and TimeCreated[@SystemTime >= '%s']]]",
		of, id, after, s.Periods[0].From.UTC().Format("2006-01-02T15:04:05.000Z"))
	last, unread := after, 0
	n, err := queryEvents(log, query, maxEventsRead, func(b []byte) error {
		e, err := activity.ParseEvent(b)
		if err != nil {
			unread++ // one that doesn't read doesn't stop the others
			return nil
		}
		if err := count(e); err != nil {
			return err // the bookmark before it
		}
		last = max(last, e.Record)
		return nil
	})
	complete := err == nil && n < maxEventsRead
	if err != nil && !errors.Is(err, errLookup) {
		a.Log.Warn("the activity: a log not read", "log", log, "err", err)
	} else if complete {
		last = max(last, newest) // read to its newest
	}
	if unread > 0 {
		a.Log.Warn("the activity: events of a log not read", "log", log, "events", unread)
	}
	// A first read that failed keeps no bookmark, nor one of an empty log (its next record's number not known: a log
	// cleared before goes on from its old numbers): the next one is a first read
	if known || last > after || complete && newest > 0 {
		if s.Bookmarks == nil {
			s.Bookmarks = map[string]int64{}
		}
		s.Bookmarks[log] = last
	}
	a.Log.Debug("the activity: a log read", "log", log, "events", n)
	return complete
}

// readStarted reads the programs started (4688), an employee's counted.
func (a *Activity) readStarted() bool {
	windir, _ := windows.GetSystemWindowsDirectory()
	return a.readEvents(securityLog, activity.SecurityAudits, activity.EventStarted, func(e activity.Event) error {
		sid, program, ok := activity.StartedOf(e)
		if !ok || !a.src.Periods.Covers(e.At) {
			return nil
		}
		p, err := a.personOf(sid)
		if err == nil && p.employee != "" {
			a.g.Started(p.employee, e.At, activity.UserPath(program, p.profile), activity.WindowsOwn(program, windir),
				securityLog, e.Record)
		}
		return err
	})
}

// readPrints reads the prints (307), an employee's counted: the printer and the pages, never the document's name.
func (a *Activity) readPrints() bool {
	return a.readEvents(activity.PrintLog, activity.PrintProvider, activity.EventPrinted, func(e activity.Event) error {
		sid, printer, pages, ok := activity.PrintedOf(e)
		if !ok || !a.src.Periods.Covers(e.At) {
			return nil
		}
		p, err := a.personOf(sid)
		if err == nil && p.employee != "" {
			a.g.Printed(p.employee, e.At, printer, pages, activity.PrintLog, e.Record)
		}
		return err
	})
}

// printLogEmpty tells the PrintService log holds no records (or isn't on the computer).
func (a *Activity) printLogEmpty() bool {
	_, newest, err := logRecords(activity.PrintLog)
	if err != nil && !errors.Is(err, windows.ERROR_EVT_CHANNEL_NOT_FOUND) {
		a.Log.Warn("the activity: the print log not read after it was set off", "err", err)
		return false
	}
	return newest == 0
}

// readSleeps reads the returns from sleep or hibernation (the System log's Power-Troubleshooter 1), the computer's:
// counted on their wake's day, their time asleep that gathering was on in on the days it falls on. A sleep is taken
// by its own time, not its event's (written seconds after the wake, maybe after a period's end).
func (a *Activity) readSleeps() bool {
	return a.readEvents(activity.SystemLog, activity.PowerProvider, activity.EventWoke, func(e activity.Event) error {
		from, to, hibernated, ok := activity.SleptOf(e)
		if !ok || hibernated && a.fastStartup(from, e.At) {
			return nil
		}
		if spans := a.src.Periods.Clip(from, to); len(spans) > 0 || a.src.Periods.Covers(to) {
			a.g.Slept(to, spans, hibernated, activity.SystemLog, e.Record)
		}
		return nil
	})
}

// fastStartup tells a boot of Fast Startup's from from to to (a "hibernation" that was a shutdown); not when the
// boot's event isn't found.
func (a *Activity) fastStartup(from, to time.Time) bool {
	fast := false
	if _, err := queryEvents(activity.SystemLog, bootQuery(from, to), 10, func(b []byte) error {
		if e, err := activity.ParseEvent(b); err == nil && activity.FastStartup(e) {
			fast = true
		}
		return nil
	}); err != nil {
		a.Log.Warn("the activity: a boot's type not read", "err", err)
	}
	return fast
}

// bootQuery selects the boots' types from from to to.
func bootQuery(from, to time.Time) string {
	return fmt.Sprintf("*[System[Provider[@Name='%s'] and (EventID=%d) and TimeCreated[@SystemTime >= '%s' and @SystemTime <= '%s']]]",
		activity.BootProvider, activity.EventBoot, from.UTC().Format("2006-01-02T15:04:05.000Z"),
		to.UTC().Format("2006-01-02T15:04:05.000Z"))
}

// PowerEvery is how often the battery report is read while gathering is on (its recent usage covers 3 days).
const PowerEvery = time.Hour

// powerGiveUp is how many reports in a row may fail after a period's end before its end is left unread.
const powerGiveUp = 3

// Settle is how long after a period's end its reads go on: an event written late (a sleep's, seconds after its
// wake) is read still.
const Settle = time.Minute

// readPower reads the battery report (powercfg /batteryreport /xml): the computer's stretches active, on battery or on
// the mains, that gathering was on in, and its batteries; written in the activity's folder, removed once read.
// Whether the read is done (a computer without powercfg has none).
func (a *Activity) readPower() bool {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return false
	}
	file := filepath.Join(a.Dir, "battery-report.xml")
	os.Remove(file)
	defer os.Remove(file)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sys, "powercfg.exe"), "/batteryreport", "/xml", "/output", file)
	out, err := cmd.CombinedOutput()
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		return true
	}
	var b []byte
	if err == nil {
		b, err = readSmall(file, activity.MaxReport)
	}
	r, perr := activity.BatteryReport{}, err
	if err == nil {
		r, perr = activity.ParseBatteryReport(b)
	}
	a.powerAt = time.Now() // tried: again in an hour, while on
	if perr != nil {
		a.powerFails++
		level := slog.LevelWarn
		if a.powerFails > 1 { // told once in a row (Windows Server makes none: each hour)
			level = slog.LevelDebug
		}
		a.Log.Log(context.Background(), level, "the activity: the battery report not read", "err", perr,
			"output", strings.TrimSpace(string(out)), "times", a.powerFails)
		return false
	}
	a.powerFails = 0
	for _, st := range r.Stretches {
		for _, c := range a.src.Periods.Clip(st.From, st.To) {
			a.g.Powered(c.From, c.To, st.OnBattery)
		}
	}
	if a.src.Periods.Covers(r.Scan) {
		a.g.Batteries(r.Scan, r.Batteries)
	}
	a.Log.Debug("the activity: the battery report read", "stretches", len(r.Stretches), "batteries", len(r.Batteries))
	return true
}

// readSmall reads a file of at most max bytes.
func readSmall(file string, max int) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err == nil && len(b) > max {
		err = fmt.Errorf("%s: over %d bytes", file, max)
	}
	return b, err
}

// startNetwork starts SRUM's network's read when due (activity.Sources.NetworkDue): its copy and read in a goroutine
// of their own (seconds to minutes, the shadow copy most of it), counted by countNetwork in the activity's loop; the
// try kept before it starts (one the service ends in, or crashes in, counted so).
func (a *Activity) startNetwork(now time.Time) {
	if a.networkBusy || !a.src.NetworkDue(now) {
		return
	}
	a.src.NetworkTry(now)
	if a.saveSources() != nil {
		return
	}
	if a.networkDone == nil {
		a.networkDone = make(chan srumRead, 1)
	}
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	a.networkBusy = true
	dir, after, done := filepath.Join(a.Dir, "srum"), a.src.NetworkFloor(), a.networkDone
	go func() { done <- fetchSrum(ctx, dir, after) }()
}

// countNetwork counts a read of SRUM's network (srum_windows.go): each row after the floor up to the copy's newest
// but NetworkMargin, its hour in a period, of a program by its path and of an employee's account, on its day; a
// service's or a Store package's rows are Windows', not a person's. The rows up to there decided, kept after the
// days. An account not told stops the count: all of it again at the next try.
func (a *Activity) countNetwork(r srumRead) {
	a.networkBusy = false
	if r.err != nil {
		a.Log.Warn("the activity: SRUM's network not read", "err", r.err, "tries", a.src.NetworkTries)
		return
	}
	s := &a.src
	cut := activity.NetworkCut(r.at, r.newest, r.overAt, r.noTable)
	l := r.at.In(time.Local)
	keptFrom := time.Date(l.Year(), l.Month(), l.Day()-activity.KeepDays, 0, 0, 0, 0, time.Local)
	a.people, a.failed = map[string]person{}, map[string]bool{} // this read's
	var counted []activity.NetworkRow
	for _, row := range r.rows {
		if !s.NetworkCounts(row.at, cut, keptFrom) {
			continue
		}
		user, app := r.ids[row.user], r.ids[row.app]
		program, ok := activity.SrumProgram(app.name, r.devices)
		if !ok || !strings.HasPrefix(user.sid, "S-1-5-21-") {
			continue
		}
		p, err := a.personOf(user.sid)
		if err != nil {
			a.Log.Warn("the activity: SRUM's network not counted, an account not told", "err", err)
			return
		}
		if p.employee != "" {
			counted = append(counted, activity.NetworkRow{At: row.at, Employee: p.employee,
				Program: activity.UserPath(program, p.profile), Sent: row.sent, Recv: row.recvd})
		}
	}
	a.g.Networked(counted)
	if cut.After(s.NetworkTo) {
		s.NetworkTo = cut
	}
	if a.save() {
		a.saveSources()
	}
	a.Log.Info("the activity: SRUM's network read", "rows", len(r.rows), "counted", len(counted), "ids", len(r.ids),
		"to", s.NetworkTo.Format(time.RFC3339), "no_table", r.noTable, "over", !r.overAt.IsZero(),
		"took", r.took.Round(time.Millisecond))
}

// clearPrints clears the PrintService log, read to its newest, so the documents' names don't stay there: whether it
// holds none now. Something printed since its read waits for the next read (a print in the moment between the newest
// record's read and the clear is gone uncounted: the next read gives it as lost). The clear is kept as the service's
// own, which the security events leave out.
func (a *Activity) clearPrints() bool {
	_, newest, err := logRecords(activity.PrintLog)
	switch {
	case errors.Is(err, windows.ERROR_EVT_CHANNEL_NOT_FOUND):
		return true
	case err != nil:
		a.Log.Warn("the activity: the print log not read before its clear", "err", err)
		return false
	case newest == 0:
		return true
	case newest > a.src.Bookmarks[activity.PrintLog]:
		return false
	}
	if err := clearLog(activity.PrintLog); err != nil {
		a.Log.Warn("the activity: the print log not cleared", "err", err)
		return false
	}
	at := time.Now().Round(0)
	noteOwnClears(at)
	a.src.Cleared = activity.PruneCleared(append(a.src.Cleared, at), at.Add(-activity.KeepCleared))
	a.saveSources()
	a.Log.Info("the activity: the print log cleared, read to its record", "record", newest)
	return true
}
