package agent

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"time"

	"github.com/lechup/wmanager/verify"
)

// The restart in the maintenance window (v1.1, requirement 34; docs/v1.1.md, decided 2026-12-02): with a state whose
// maintenance turns it on, a computer that needs a restart (Windows' updates, a program's, a script's) restarts in
// its window, after a notice to the person signed in, who may postpone it (an hour, four, until the next window)
// until the deadline; no choice within the notice is the restart; with nobody signed in it restarts at once. At most
// one restart in each of the window's occurrences, so a restart Windows keeps asking for doesn't loop.

// RestartFile is the restart's record in the agent's folder.
const RestartFile = "restart.json"

// RestartEvery is how often the restart is looked at.
const RestartEvery = 20 * time.Second

// The person's choices on the notice.
const (
	ChoiceNow  = "now"
	Choice1h   = "1h"
	Choice4h   = "4h"
	ChoiceNext = "next"
)

// WindowGrace is the start of each window in which nothing restarts: the scheduled update, which starts there, takes
// the payload's lock (Busy) within it, and its run isn't killed before it begins.
const WindowGrace = 5 * time.Minute

// NeededGrace is how long a restart not needed any more keeps its record: a need that comes back within it (a flag
// written again) keeps its deadline.
const NeededGrace = time.Hour

// restartRecord is since when a restart is needed (and since when not, for NeededGrace), until when it is postponed,
// the notice under way, and the last restart the agent made.
type restartRecord struct {
	NeededSince    time.Time `json:"needed_since,omitzero"`
	NotSince       time.Time `json:"not_since,omitzero"`
	PostponedUntil time.Time `json:"postponed_until,omitzero"`
	NoticeAt       time.Time `json:"notice_at,omitzero"`  // when the notice began (zero: none under way)
	RestartAt      time.Time `json:"restart_at,omitzero"` // the notice's end: the restart
	LastRestart    time.Time `json:"last_restart,omitzero"`
}

// Notice is what the notice shows: when the restart comes, until when it may be postponed (zero: past the deadline,
// it may not), and when the next window starts.
type Notice struct {
	RestartAt  time.Time
	Deadline   time.Time
	NextWindow time.Time
}

// Restarter looks at the restart every RestartEvery; its platform's parts are its functions.
type Restarter struct {
	Dir string
	Now func() time.Time // the computer's clock, in its local time
	// Maintenance is the held state's for this computer (nil: none, v1.0's: no restart by itself)
	Maintenance func() *verify.ComputerMaintenance
	Needed      func() bool           // a restart is needed
	Busy        func() bool           // the payload runs, or a job: nothing until it ends (the update first)
	SignedIn    func() bool           // a person is signed in (at the screen or disconnected)
	Show        func(Notice) error    // the notice, in the person's session
	Alive       func() bool           // the notice shown is still there (nil: taken to be)
	Choice      func() (string, bool) // the person's choice, taken once
	EndNotice   func()                // the notice closed
	Restart     func(reason string) error
	Log         *slog.Logger
	saidErr     string // the notice's last error, said once until another
}

func (r *Restarter) record() restartRecord {
	var rec restartRecord
	if err := read(r.Dir, RestartFile, &rec); err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.Log.Warn("the restart's record doesn't read; starting again", "err", err)
	}
	return rec
}

func (r *Restarter) save(rec restartRecord) {
	if err := write(r.Dir, RestartFile, rec); err != nil {
		r.Log.Error("the restart's record isn't written", "err", err)
	}
}

// Run looks at the restart every RestartEvery until ctx ends.
func (r *Restarter) Run(ctx context.Context) {
	for ctx.Err() == nil {
		r.Step()
		sleep(ctx, RestartEvery)
	}
}

// Step looks at the restart once.
func (r *Restarter) Step() {
	now := r.Now()
	rec := r.record()
	m := r.Maintenance()
	if m == nil || !m.Restart || !r.Needed() {
		if !rec.NoticeAt.IsZero() {
			r.EndNotice()
		}
		switch {
		case rec.NeededSince.IsZero():
		case rec.NotSince.IsZero(): // not needed now: forgotten after NeededGrace, unless needed again
			rec.NoticeAt, rec.RestartAt, rec.NotSince = time.Time{}, time.Time{}, now
			r.save(rec)
		case now.Sub(rec.NotSince) >= NeededGrace:
			r.save(restartRecord{LastRestart: rec.LastRestart})
		case !rec.NoticeAt.IsZero():
			rec.NoticeAt, rec.RestartAt = time.Time{}, time.Time{}
			r.save(rec)
		}
		return
	}
	if rec.NeededSince.IsZero() || !rec.NotSince.IsZero() {
		if rec.NeededSince.IsZero() {
			rec.NeededSince = now
			r.Log.Info("a restart is needed: in the maintenance window", "window_of", m.WindowOf, "deadline_days", m.DeadlineDays)
		}
		rec.NotSince = time.Time{}
		r.save(rec)
	}
	deadline := rec.NeededSince.Add(time.Duration(m.DeadlineDays) * 24 * time.Hour)
	_, windowEnd, in := WindowAt(m.Window, now)

	if !rec.NoticeAt.IsZero() { // the notice under way: the person's choice, or its end
		if c, ok := r.Choice(); ok {
			switch until := r.postponed(c, m, now, deadline); {
			case c == ChoiceNow:
				r.restart(&rec, now, "restart now, chosen on the notice")
				return
			case !until.IsZero():
				rec.PostponedUntil, rec.NoticeAt, rec.RestartAt = until, time.Time{}, time.Time{}
				r.save(rec)
				r.EndNotice()
				r.Log.Info("the restart postponed on the notice", "choice", c, "until", until)
				return
			default:
				r.Log.Warn("a choice the notice doesn't offer now, left", "choice", c)
			}
		}
		switch {
		case !in: // a notice left from a window gone by (the computer asleep, say): none restarts outside its window
			r.EndNotice()
			rec.NoticeAt, rec.RestartAt = time.Time{}, time.Time{}
			r.save(rec)
			r.Log.Info("the notice outlived its window: the restart waits for the next")
		case now.Before(rec.RestartAt.Add(-5*time.Second)) && r.Alive != nil && !r.Alive() && !deadline.Before(now):
			// The notice went without a choice before its time (it failed to show): shown again, not restarted unseen
			rec.NoticeAt, rec.RestartAt = time.Time{}, time.Time{}
			r.save(rec)
			r.sayErr("the notice ended before its time without a choice; showing it again")
		case !now.Before(rec.RestartAt) && r.busy():
		case !now.Before(rec.RestartAt):
			r.restart(&rec, now, "the notice's time is up")
		}
		return
	}
	start := windowStart(m.Window, now)
	if !in || now.Sub(start) < WindowGrace || now.Before(rec.PostponedUntil) || !rec.LastRestart.Before(start) || r.busy() {
		return // outside the window or at its start, postponed, restarted in this one already, the update (a job) running
	}
	if !r.SignedIn() {
		r.restart(&rec, now, "in the maintenance window, nobody signed in")
		return
	}
	n := Notice{RestartAt: now.Add(time.Duration(m.NoticeMinutes) * time.Minute), NextWindow: NextWindow(m.Window, now)}
	if n.RestartAt.After(windowEnd) {
		return // the notice wouldn't end in the window: the next one
	}
	if now.Before(deadline) {
		n.Deadline = deadline
	}
	if err := r.Show(n); err != nil {
		if n.Deadline.IsZero() { // past the deadline: restarted without the notice rather than never
			r.sayErr("the notice couldn't be shown; past the deadline, restarting at its time anyway: " + err.Error())
		} else {
			r.sayErr("the notice couldn't be shown; trying again: " + err.Error())
			return
		}
	} else {
		r.saidErr = ""
	}
	rec.NoticeAt, rec.RestartAt = now, n.RestartAt
	r.save(rec)
	r.Log.Info("the restart's notice shown", "restart_at", n.RestartAt, "deadline", deadline)
}

// windowStart is the start of the window's occurrence t is in (zero outside).
func windowStart(w verify.Window, t time.Time) time.Time {
	s, _, _ := WindowAt(w, t)
	return s
}

// busy says whether the payload or a job runs: the restart waits for it.
func (r *Restarter) busy() bool { return r.Busy != nil && r.Busy() }

// sayErr says an error of the notice once, until another comes (it is tried every RestartEvery).
func (r *Restarter) sayErr(msg string) {
	if msg != r.saidErr {
		r.saidErr = msg
		r.Log.Error(msg)
	}
}

// postponed is until when a choice postpones the restart: an hour, four, or the next window's start, at most until
// the deadline (zero for a choice that doesn't postpone, or past the deadline).
func (r *Restarter) postponed(c string, m *verify.ComputerMaintenance, now, deadline time.Time) time.Time {
	if !now.Before(deadline) {
		return time.Time{}
	}
	var until time.Time
	switch c {
	case Choice1h:
		until = now.Add(time.Hour)
	case Choice4h:
		until = now.Add(4 * time.Hour)
	case ChoiceNext:
		until = NextWindow(m.Window, now)
	default:
		return time.Time{}
	}
	if until.IsZero() || until.After(deadline) {
		until = deadline
	}
	return until
}

// restart records the restart, then restarts the computer.
func (r *Restarter) restart(rec *restartRecord, now time.Time, why string) {
	if !rec.NoticeAt.IsZero() {
		r.EndNotice()
	}
	before := *rec
	*rec = restartRecord{LastRestart: now} // one needed after it is a new one, its deadline from then
	r.save(*rec)
	r.Log.Info("restarting the computer", "why", why)
	if err := r.Restart("wmanager: " + why); err != nil {
		r.Log.Error("the computer didn't restart; trying again", "err", err)
		before.NoticeAt, before.RestartAt = time.Time{}, time.Time{}
		*rec = before // its deadline kept, the window's restart not counted
		r.save(*rec)
	}
}
