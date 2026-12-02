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

// restartRecord is since when a restart is needed, until when it is postponed, the notice under way, and the last
// restart the agent made.
type restartRecord struct {
	NeededSince    time.Time `json:"needed_since,omitzero"`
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
	SignedIn    func() bool           // a person is signed in to tell
	Show        func(Notice) error    // the notice, in the person's session
	Choice      func() (string, bool) // the person's choice, taken once
	EndNotice   func()                // the notice closed
	Restart     func(reason string) error
	Log         *slog.Logger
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
		if !rec.NeededSince.IsZero() || !rec.NoticeAt.IsZero() || !rec.PostponedUntil.IsZero() {
			r.save(restartRecord{LastRestart: rec.LastRestart}) // nothing needed now: what was postponed is done
		}
		return
	}
	if rec.NeededSince.IsZero() {
		rec.NeededSince = now
		r.save(rec)
		r.Log.Info("a restart is needed: in the maintenance window", "window_of", m.WindowOf, "deadline_days", m.DeadlineDays)
	}
	deadline := rec.NeededSince.Add(time.Duration(m.DeadlineDays) * 24 * time.Hour)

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
		if !now.Before(rec.RestartAt) {
			r.restart(&rec, now, "the notice's time is up")
		}
		return
	}
	start, _, in := WindowAt(m.Window, now)
	if !in || now.Before(rec.PostponedUntil) || !rec.LastRestart.Before(start) {
		return // outside the window, postponed, or restarted in this one already
	}
	if !r.SignedIn() {
		r.restart(&rec, now, "in the maintenance window, nobody signed in")
		return
	}
	n := Notice{RestartAt: now.Add(time.Duration(m.NoticeMinutes) * time.Minute), NextWindow: NextWindow(m.Window, now)}
	if now.Before(deadline) {
		n.Deadline = deadline
	}
	if err := r.Show(n); err != nil {
		if n.Deadline.IsZero() { // past the deadline: restarted without the notice rather than never
			r.Log.Error("the notice couldn't be shown; past the deadline, restarting at its time anyway", "err", err)
		} else {
			r.Log.Error("the notice couldn't be shown; trying again", "err", err)
			return
		}
	}
	rec.NoticeAt, rec.RestartAt = now, n.RestartAt
	r.save(rec)
	r.Log.Info("the restart's notice shown", "restart_at", n.RestartAt, "deadline", deadline)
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
	*rec = restartRecord{LastRestart: now} // one needed after it is a new one, its deadline from then
	r.save(*rec)
	r.Log.Info("restarting the computer", "why", why)
	if err := r.Restart("wmanager: " + why); err != nil {
		r.Log.Error("the computer didn't restart", "err", err)
	}
}
