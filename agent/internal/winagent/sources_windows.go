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
// Security log's events 4688 once the audit of process creation is on. While gathering is on the service sets
// Windows' settings the sources need, again each read where a policy set them back; once it stops, it sets back what
// is still as it set it, as it found it the first time it set it.

// SourcesEvery is how often the sources are read.
const SourcesEvery = 10 * time.Minute

// SecurityLogSize is the Security log's largest size while gathering is on, as Microsoft's security baselines set it
// (196,608 KB): about a thousand processes started an hour fill Windows' 20 MB in a day (trial 55), and the log is
// the computer's own record of its security events too. A larger one is left.
const SecurityLogSize = 196608 << 10

// maxStartedRead is the most events a read takes: the rest the next.
const maxStartedRead = 20000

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
	a.people = map[string]person{} // this read's
	if on || s.Unread {
		if a.readStarted() && !on {
			s.Unread = false
		}
	}
	if !on && s.Found != nil {
		if err := setBack(*s.Found, a.Log); err != nil {
			a.Log.Warn("the activity: Windows' settings not set back yet", "err", err)
		} else {
			s.Found = nil
		}
	}
	if a.save() { // the days' sums kept before the bookmark after them, or the bookmark kept later
		a.saveSources()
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
}

// setBack sets back Windows' settings as found, those still as the service set them (another's change since stays).
func setBack(f activity.Found, log *slog.Logger) error {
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
	if err := setBack(*s.Found, log); err != nil {
		return err
	}
	s.Found = nil
	return st.SaveSources(s)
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
		if a.lookupFails[sid]++; a.lookupFails[sid] < lookupGiveUp {
			a.Log.Warn("the activity: an account not told: the read goes on from it later", "sid", sid, "err", err)
			return person{}, errLookup
		}
		a.Log.Warn("the activity: an account not told, again: taken as not an employee's", "sid", sid, "err", err)
	}
	delete(a.lookupFails, sid)
	a.people[sid] = p
	return p, nil
}

// readStarted reads the programs started since the bookmark: an employee's in a period gathering was on, counted.
// It tells whether the read came to the log's newest.
func (a *Activity) readStarted() bool {
	s := &a.src
	if len(s.Periods) == 0 {
		return true
	}
	mark, known := s.Bookmarks[securityLog]
	oldest, newest, err := logRecords(securityLog)
	if err != nil {
		a.Log.Warn("the activity: the Security log not read", "err", err)
		return false
	}
	after, lost := activity.Resume(mark, known, oldest, newest)
	if lost != 0 {
		a.Log.Warn("the activity: the Security log's records gone before they were read", "lost", lost)
	}
	if lost < 0 { // made anew: its numbers from 1 again
		a.g.Renumbered(securityLog, newest)
	}
	// What is older than the first period is left by the log itself: after a long stop, or at the first read
	query := fmt.Sprintf("*[System[(EventID=%d) and (EventRecordID > %d) and TimeCreated[@SystemTime >= '%s']]]",
		activity.EventStarted, after, s.Periods[0].From.UTC().Format("2006-01-02T15:04:05.000Z"))
	windir, _ := windows.GetSystemWindowsDirectory()
	last, unread, counted := after, 0, 0
	n, err := queryEvents(securityLog, query, maxStartedRead, func(b []byte) error {
		e, err := activity.ParseEvent(b)
		if err != nil {
			unread++ // one that doesn't read doesn't stop the others
			return nil
		}
		if sid, program, ok := activity.StartedOf(e); ok && s.Periods.Covers(e.At) {
			p, err := a.personOf(sid)
			if err != nil {
				return err // the bookmark before it
			}
			if p.employee != "" && a.g.Started(p.employee, e.At, activity.UserPath(program, p.profile),
				activity.WindowsOwn(program, windir), securityLog, e.Record) {
				counted++
			}
		}
		last = max(last, e.Record)
		return nil
	})
	complete := err == nil && n < maxStartedRead
	if err != nil && !errors.Is(err, errLookup) {
		a.Log.Warn("the activity: the Security log not read", "err", err)
	} else if complete {
		last = max(last, newest) // read to its newest
	}
	if unread > 0 {
		a.Log.Warn("the activity: events of the Security log not read", "events", unread)
	}
	if known || last > after || complete { // a first read that failed keeps no bookmark: the next one is a first read
		if s.Bookmarks == nil {
			s.Bookmarks = map[string]int64{}
		}
		s.Bookmarks[securityLog] = last
	}
	a.Log.Debug("the activity: the programs started read", "events", n, "counted", counted)
	return complete
}
