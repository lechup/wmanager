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
// until the deadline; no choice within the notice is the restart; with nobody signed in it restarts at once. With a
// person signed in it doesn't restart unseen: a run under way at the notice's end (the update first), a notice whose
// end went by unseen (the computer asleep), one closed before its time are followed by a notice again. At most one
// restart in each of the window's occurrences, so a restart Windows keeps asking for doesn't loop.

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

// RestartLate is how long after the notice's end the restart may still come: later (the computer asleep, the agent
// stopped), the notice is shown again first, not restarted unseen.
const RestartLate = time.Minute

// restartRecord is since when a restart is needed (and since when not, for NeededGrace), until when it is postponed,
// the notice under way, a "restart now" waiting for a run, and the last restart the agent made.
type restartRecord struct {
	NeededSince    time.Time `json:"needed_since,omitzero"`
	NotSince       time.Time `json:"not_since,omitzero"`
	PostponedUntil time.Time `json:"postponed_until,omitzero"`
	NoticeAt       time.Time `json:"notice_at,omitzero"`  // when the notice began (zero: none under way)
	RestartAt      time.Time `json:"restart_at,omitzero"` // the notice's end: the restart
	// NowAt is when the person chose "restart now" while the payload, a job or an action ran: the restart as soon as
	// it ends, in that window's occurrence
	NowAt time.Time `json:"now_at,omitzero"`
	// AgainAt is when a notice past the deadline was last shown again, one having ended before its time (a
	// postponement refused, the notice gone): once in each window's occurrence, then the restart is at its time
	AgainAt     time.Time `json:"again_at,omitzero"`
	LastRestart time.Time `json:"last_restart,omitzero"`
	// Final says the notice under way is the short one before the restart for a BIOS update's install that ran;
	// FinalAgain that it was shown again, its end slept through: not a third time
	Final      bool `json:"final,omitzero"`
	FinalAgain bool `json:"final_again,omitzero"`
}

// Notice is what the notice shows: when the restart comes, until when it may be postponed (zero: past the deadline,
// it may not), and when the next window starts.
type Notice struct {
	RestartAt  time.Time
	Deadline   time.Time
	NextWindow time.Time
	// A BIOS update's words (v1.4, part 33d-2): its install at the restart; done, the short notice before it; under
	// way (no time, no choices: ended by EndNotice)
	BIOS, Final, Installing bool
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
	// BIOS is the BIOS update's part in the restart (v1.4, part 33d-2; nil: none): one waiting is a reason for the
	// notice whatever the maintenance's restart, outside the window too when its job asked for it at once (from then
	// to the first window after); one installed restarts the computer at once, its notice having ended
	BIOS func() BIOSUpdateWait
	// Flash installs the BIOS update waiting, just before the restart (the notice's end, nobody signed in): BIOSRan
	// when the computer is to restart for it; BIOSUnchanged and nothing else needing the restart, none comes;
	// BIOSWindowsRestart, the restart for what the BIOS update waits for (Windows' own firmware staged, a Lenovo's
	// setting changed; the same still waiting after the agent's restart for it: BIOSUnchanged, the BIOS update dropped)
	Flash func() BIOSFlash
	// FlashRestart counts a restart started for an install that ran, or for what it waits for (nil: none counted)
	FlashRestart func()
	// BIOSOffMains records a BIOS update fetched that waits for mains power in a window, once a window (nil: none;
	// part 33d-3c-2): why its notice didn't come
	BIOSOffMains func()
	Restart      func(reason string) error
	Log          *slog.Logger
	saidErr      string    // the notice's last error, said once until another
	saidWindow   time.Time // the window's start it was said in: said again in the next
	offMainsAt   time.Time // the window's start a BIOS update waiting for mains power was recorded in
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
	b := r.bios()
	if m != nil && b.OffMains && r.BIOSOffMains != nil {
		r.offMains(m, b, now)
	}
	if m != nil && b.Waiting && !b.Tried.IsZero() {
		// Its install changed nothing for now in this window's occurrence (no mains power, say; the at once one's too):
		// the next window's
		if start, _, in := WindowAt(m.Window, now); !in || !b.Tried.Before(start) {
			b.Waiting = false
		}
	}
	if b.Flashed {
		r.flashed(&rec, b, m, now)
		return
	}
	if m == nil || !b.Waiting && (!m.Restart || !r.Needed()) {
		if !rec.NoticeAt.IsZero() {
			r.EndNotice()
		}
		switch {
		case rec.NeededSince.IsZero():
			if !rec.NoticeAt.IsZero() { // a notice left (a BIOS update's short one, its record cleared)
				rec.NoticeAt, rec.RestartAt, rec.Final, rec.FinalAgain = time.Time{}, time.Time{}, false, false
				r.save(rec)
			}
		case rec.NotSince.IsZero(): // not needed now: forgotten after NeededGrace, unless needed again
			rec.NoticeAt, rec.RestartAt, rec.NowAt, rec.NotSince = time.Time{}, time.Time{}, time.Time{}, now
			rec.Final, rec.FinalAgain = false, false
			r.save(rec)
		case now.Sub(rec.NotSince) >= NeededGrace:
			r.save(restartRecord{LastRestart: rec.LastRestart})
		case !rec.NoticeAt.IsZero() || !rec.NowAt.IsZero():
			rec.NoticeAt, rec.RestartAt, rec.NowAt = time.Time{}, time.Time{}, time.Time{}
			rec.Final, rec.FinalAgain = false, false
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
	start, windowEnd, in := WindowAt(m.Window, now)
	if in && !start.Equal(r.saidWindow) { // an error said in a window gone by is said again in this one
		r.saidWindow, r.saidErr = start, ""
	}
	// The BIOS update asked for at once: from then until the first window after it, as in a window
	if !in && b.Waiting && !b.At.IsZero() && !now.Before(b.At) {
		next := NextWindow(m.Window, b.At)
		if next.IsZero() {
			next = b.At.Add(24 * time.Hour)
		}
		if now.Before(next) {
			start, windowEnd, in = b.At, next, true
		}
	}

	if !rec.NowAt.IsZero() { // "restart now" chosen while a run went on: the restart once it ends
		switch {
		case !in || rec.NowAt.Before(start): // the window ended first: the next one's notice, not a restart unseen
			rec.NowAt = time.Time{}
			r.save(rec)
			r.Log.Info("the window ended before the run the restart chosen waited for: a notice in the next")
		case r.busy():
			return
		default:
			r.restart(&rec, b, now, "restart now, chosen on the notice, after the run it waited for")
			return
		}
	}
	if !rec.NoticeAt.IsZero() { // the notice under way: the person's choice, or its end
		switch {
		case !in: // a notice left from a window gone by (the computer asleep, say): none restarts outside its window
			r.endNotice(&rec)
			r.Log.Info("the notice outlived its window: the restart waits for the next")
			return
		case now.Sub(rec.RestartAt) > RestartLate: // its end long gone (the computer asleep, the agent stopped)
			if !now.Before(deadline) && !rec.AgainAt.Before(start) {
				// Past the deadline, shown again already in this window: no third (a computer put to sleep just before
				// each notice's end would hold the restart off)
				if r.busy() {
					return
				}
				r.restart(&rec, b, now, "past the deadline, its notice shown again already in this window")
				return
			}
			if !now.Before(deadline) {
				rec.AgainAt = now
			}
			r.endNotice(&rec)
			r.Log.Info("the notice ended a while ago: shown again before the restart")
			return
		}
		refused := false
		if c, ok := r.Choice(); ok {
			switch until := r.postponed(c, m, now, deadline); {
			case c == ChoiceNow && r.busy(): // the update first, then the restart
				rec.NowAt = now
				r.endNotice(&rec)
				r.Log.Info("restart now, chosen on the notice: once the run under way ends")
				return
			case c == ChoiceNow:
				r.restart(&rec, b, now, "restart now, chosen on the notice")
				return
			case !until.IsZero():
				rec.PostponedUntil = until
				r.endNotice(&rec)
				r.Log.Info("the restart postponed on the notice", "choice", c, "until", until)
				return
			default: // a postponement that came past the deadline (chosen just before it): its notice closed
				r.Log.Warn("a postponement past the deadline, refused", "choice", c)
				refused = true
			}
		}
		gone := now.Before(rec.RestartAt.Add(-5*time.Second)) && r.Alive != nil && !r.Alive()
		switch {
		case gone && now.Before(deadline):
			// The notice went without a choice before its time (it failed to show): shown again, not restarted unseen
			r.endNotice(&rec)
			r.sayErr("the notice ended before its time without a choice; showing it again")
		case (gone || refused) && rec.AgainAt.Before(start):
			// Past the deadline: shown again, without the postponing, not restarted unseen; once in the window, so a
			// notice closed each time doesn't hold the restart off
			rec.AgainAt = now
			r.endNotice(&rec)
			r.Log.Warn("the notice ended before its time past the deadline; showing it again, without postponing")
		case !now.Before(rec.RestartAt) && r.busy():
			// A run under way at its end (the update first): the restart after it, and after a notice again
			r.endNotice(&rec)
			r.Log.Info("a run under way at the notice's end: a notice again once it ends")
		case !now.Before(rec.RestartAt):
			r.restart(&rec, b, now, "the notice's time is up")
		}
		return
	}
	postponed := rec.PostponedUntil
	if deadline.Before(postponed) { // a deadline shortened since (a new state's) cuts the postponement too
		postponed = deadline
	}
	if !in || now.Sub(start) < WindowGrace || now.Before(postponed) || !rec.LastRestart.Before(start) || r.busy() {
		return // outside the window or at its start, postponed, restarted in this one already, the update (a job) running
	}
	if !r.SignedIn() {
		r.restart(&rec, b, now, "in the maintenance window, nobody signed in")
		return
	}
	n := Notice{RestartAt: now.Add(time.Duration(m.NoticeMinutes) * time.Minute), NextWindow: NextWindow(m.Window, now),
		BIOS: b.Waiting}
	// Its end a minute before the window's at the latest: the step that comes at its end is still in the window
	if last := windowEnd.Add(-RestartLate); n.RestartAt.After(last) {
		if now.Before(deadline) {
			return // the notice wouldn't end in the window: the next one
		}
		// Past the deadline: a shorter notice, to the window's end, rather than none (a notice closed each time, its
		// next not fitting, would hold the restart off window after window); with under a minute for it, at once
		if last.Sub(now) < time.Minute {
			r.restart(&rec, b, now, "past the deadline, the window ending: no time left for a notice")
			return
		}
		n.RestartAt = last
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

// endNotice closes the notice under way and forgets it: the next is shown as a new one.
func (r *Restarter) endNotice(rec *restartRecord) {
	if !rec.NoticeAt.IsZero() {
		r.EndNotice()
	}
	rec.NoticeAt, rec.RestartAt, rec.Final, rec.FinalAgain = time.Time{}, time.Time{}, false, false
	r.save(*rec)
}

// busy says whether the payload or a job runs: the restart waits for it.
func (r *Restarter) busy() bool { return r.Busy != nil && r.Busy() }

// sayInfo says a passing state once, until something else is said.
func (r *Restarter) sayInfo(msg string) {
	if msg != r.saidErr {
		r.saidErr = msg
		r.Log.Info(msg)
	}
}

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

// offMains records, once a window, a BIOS update fetched that waits for mains power in it (in the window, or from
// its job's at once to the first window after; not in a window its install changed nothing in, which said why).
func (r *Restarter) offMains(m *verify.ComputerMaintenance, b BIOSUpdateWait, now time.Time) {
	start, _, in := WindowAt(m.Window, now)
	if !in && !b.At.IsZero() && !now.Before(b.At) {
		next := NextWindow(m.Window, b.At)
		if next.IsZero() {
			next = b.At.Add(24 * time.Hour)
		}
		start, in = b.At, now.Before(next)
	}
	if !in || start.Equal(r.offMainsAt) || !b.Tried.IsZero() && !b.Tried.Before(start) {
		return
	}
	r.offMainsAt = start
	r.BIOSOffMains()
}

// bios is the BIOS update's part (none without BIOS).
func (r *Restarter) bios() BIOSUpdateWait {
	if r.BIOS == nil {
		return BIOSUpdateWait{}
	}
	return r.BIOS()
}

// BIOSFinalNotice is the short notice before the restart for a BIOS update's install that ran, to a person signed in
// who didn't see the notice end (decided 2026-12-22): not to be postponed, BitLocker being suspended for the restart.
const BIOSFinalNotice = 5 * time.Minute

// flashed restarts the computer for the BIOS update's install that ran: at once, whatever the window, after a run
// under way; a person signed in who didn't see the notice end (signed in during the install, the computer asleep, a
// job run meanwhile, the agent's run before ended) first gets the short notice.
func (r *Restarter) flashed(rec *restartRecord, b BIOSUpdateWait, m *verify.ComputerMaintenance, now time.Time) {
	const why = "the BIOS update's install ran"
	switch {
	case r.busy():
	case !r.SignedIn():
		r.restart(rec, b, now, why)
	case rec.Final && !rec.NoticeAt.IsZero() && now.Sub(rec.RestartAt) > RestartLate && rec.FinalAgain:
		// Its end slept through twice: not shown a third time (put to sleep before each end, it would hold the
		// restart off, BitLocker suspended)
		r.restart(rec, b, now, why+", its short notice shown again already")
	case rec.NoticeAt.IsZero() || !rec.Final || now.Sub(rec.RestartAt) > RestartLate:
		// None under way, another's, or its end long gone (the computer asleep): the short one, its end the restart
		again := rec.Final && !rec.NoticeAt.IsZero()
		if !rec.NoticeAt.IsZero() {
			r.EndNotice()
		}
		n := Notice{RestartAt: now.Add(BIOSFinalNotice), BIOS: true, Final: true}
		if m != nil {
			n.NextWindow = NextWindow(m.Window, now)
		}
		if err := r.Show(n); err != nil {
			r.sayErr("the BIOS update's short notice couldn't be shown; restarting at its time anyway: " + err.Error())
		}
		rec.NoticeAt, rec.RestartAt, rec.NowAt, rec.Final, rec.FinalAgain = now, n.RestartAt, time.Time{}, true, again
		r.save(*rec)
		r.Log.Info("the BIOS update's install ran: its short notice shown", "restart_at", n.RestartAt)
	default:
		if c, ok := r.Choice(); ok && c == ChoiceNow || !now.Before(rec.RestartAt) {
			r.restart(rec, b, now, why)
		}
	}
}

// restart records the restart, then restarts the computer: the BIOS update waiting (b, the Step's) installed first,
// no restart when it changed nothing and nothing else needs one, the notice again when it wasn't tried; after its
// install, a run begun meanwhile or a person who didn't see the notice end (signed in during it, the computer asleep
// through it) first (flashed); for what the BIOS update waits for (BIOSWindowsRestart: firmware Windows staged, a
// Lenovo's setting changed), not for them, the BIOS update in the next window.
func (r *Restarter) restart(rec *restartRecord, b BIOSUpdateWait, now time.Time, why string) {
	// Its notice's end seen (in its time, not slept through), or "restart now" chosen
	seen := !rec.NoticeAt.IsZero() && now.Sub(rec.RestartAt) <= RestartLate || !rec.NowAt.IsZero()
	if !rec.NoticeAt.IsZero() {
		r.EndNotice()
	}
	flashed := b.Flashed
	alone := false // the restart for what the BIOS update waits for only
	if r.Flash != nil && b.Waiting {
		m := r.Maintenance()
		// The install under way told to the person signed in (not to switch the computer off), until it ends
		shown := r.SignedIn() && r.Show(Notice{BIOS: true, Installing: true}) == nil
		f := r.Flash()
		if shown {
			r.EndNotice()
		}
		switch f {
		case BIOSNotTried:
			rec.NoticeAt, rec.RestartAt, rec.NowAt = time.Time{}, time.Time{}, time.Time{}
			r.save(*rec)
			r.sayInfo("the BIOS update not installed now (the agent's update, its lock, the service stopping): " +
				"its notice again")
			return
		case BIOSUnchanged:
			if m == nil || !m.Restart || !r.Needed() {
				*rec = restartRecord{LastRestart: rec.LastRestart}
				r.save(*rec)
				r.Log.Info("no restart: the BIOS update, its only reason, changed nothing")
				return
			}
		case BIOSWindowsRestart:
			// Firmware Windows staged first (decided 2026-12-23), or a Lenovo's setting changed for the flash (33d-3b):
			// restarted for it as the notice said, the BIOS update in the next window; a run begun meanwhile, or a
			// person who didn't see the notice end, then too
			why += ", for what the BIOS update waits for (firmware Windows staged, a BIOS setting; the BIOS update in " +
				"the next window)"
			alone = m == nil || !m.Restart || !r.Needed()
			slept := r.Now().Sub(now) > BIOSInstallWait+RestartLate
			if r.busy() || r.SignedIn() && (!seen || slept) {
				if alone {
					*rec = restartRecord{LastRestart: rec.LastRestart}
				} else { // another reason's restart, its deadline kept
					rec.NoticeAt, rec.RestartAt, rec.NowAt = time.Time{}, time.Time{}, time.Time{}
				}
				r.save(*rec)
				r.Log.Info("no restart now for what the BIOS update waits for (a run under way, or the notice's end " +
					"not seen): the BIOS update's notice again in the next window")
				return
			}
			flashed = true // the restart for it recorded (FlashRestart)
		case BIOSRan:
			why, flashed = why+", after the BIOS update's install", true
			slept := r.Now().Sub(now) > BIOSInstallWait+RestartLate // longer than it may take: the computer asleep
			if r.busy() || r.SignedIn() && (!seen || slept) {
				rec.NoticeAt, rec.RestartAt, rec.NowAt = time.Time{}, time.Time{}, time.Time{}
				r.save(*rec)
				r.Log.Info("the BIOS update's install ran: the restart after the run under way, or its short notice")
				return
			}
		}
	}
	before := *rec
	*rec = restartRecord{LastRestart: now} // one needed after it is a new one, its deadline from then
	r.save(*rec)
	r.Log.Info("restarting the computer", "why", why)
	if err := r.Restart("wmanager: " + why); err != nil {
		again := "trying again"
		if alone { // the BIOS update tried in this window: nothing else to try again for
			again = "the BIOS update's notice again in the next window"
		}
		r.sayErr("the computer didn't restart; " + again + ": " + err.Error())
		before.NoticeAt, before.RestartAt = time.Time{}, time.Time{}
		*rec = before // its deadline kept, the window's restart not counted
		r.save(*rec)
		return
	}
	r.saidErr = ""
	if flashed && r.FlashRestart != nil {
		r.FlashRestart()
	}
}
