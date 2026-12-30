package winagent

import (
	"errors"
	"fmt"
	"log/slog"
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
		started := true
		if on || s.Unread {
			started = a.readStarted()
		}
		printsRead = a.readPrints()
		if started && printsRead && !on {
			s.Unread = false
		}
	}
	// The days' sums kept before the bookmark after them (else the bookmark kept later), and the prints counted kept
	// before their events are cleared
	kept := a.save() && a.saveSources() == nil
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

// readEvents reads a log's events of an id since its bookmark, those in a period gathering was on handed to count
// (an error stops the read before that event, to go on from it the next time): whether the read came to the log's
// newest. A log not on the computer has none.
func (a *Activity) readEvents(log string, id int, count func(e activity.Event) error) bool {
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
	query := fmt.Sprintf("*[System[(EventID=%d) and (EventRecordID > %d) and TimeCreated[@SystemTime >= '%s']]]",
		id, after, s.Periods[0].From.UTC().Format("2006-01-02T15:04:05.000Z"))
	last, unread := after, 0
	n, err := queryEvents(log, query, maxEventsRead, func(b []byte) error {
		e, err := activity.ParseEvent(b)
		if err != nil {
			unread++ // one that doesn't read doesn't stop the others
			return nil
		}
		if s.Periods.Covers(e.At) {
			if err := count(e); err != nil {
				return err // the bookmark before it
			}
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
	return a.readEvents(securityLog, activity.EventStarted, func(e activity.Event) error {
		sid, program, ok := activity.StartedOf(e)
		if !ok {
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
	return a.readEvents(activity.PrintLog, activity.EventPrinted, func(e activity.Event) error {
		sid, printer, pages, ok := activity.PrintedOf(e)
		if !ok {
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
