package activity

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// The service's side of the helpers (docs/v1.5.md, "What a computer gathers"): which sessions are an employee's, when
// a helper is started in one (and again after it ends, never into a session being closed), each helper's samples
// taken into the day's sums, and a session's time without them counted as not gathered. The Windows calls are the
// service's (agent/internal/winagent); what they decide is here.

// LookEvery is how often the service reads the sessions besides Windows' notices, which are a cue to read them.
const LookEvery = 30 * time.Second

// The exit codes of a helper that ended with its session (trial 53): at the sign-out (0x40010004), and started into a
// session being closed (0xC0000142, its DLLs not set up). Neither is started again into that session.
const (
	ExitSignedOut uint32 = 0x40010004
	ExitClosing   uint32 = 0xC0000142
)

// The waits before a helper that ended is started again: from 5 seconds, twice as long each time, at most 5 minutes;
// one that ran 10 minutes starts from the first again.
const (
	FirstWait = 5 * time.Second
	MaxWait   = 5 * time.Minute
	RanLong   = 10 * time.Minute
)

// QuietLong is how long a running helper may give no samples before a look counts the time as not gathered. A
// sign-out stops the helper's samples a while before Windows ends it (23 seconds in part 44a-2's trial), and that time,
// the session closing, isn't counted: a shorter stretch is counted when it ends, at the helper's next sample or at its
// end when it isn't the sign-out's.
const QuietLong = 2 * LookEvery

// MaxLines is the most lines a helper may write in a minute: 12 at its pace, a few more for its timer's drift. Past
// them the service ends it (it starts again after its wait).
const MaxLines = 20

// Session is a session as the service reads it.
type Session struct {
	ID uint32
	// Logon is its sign-in's time: an ID used again for another sign-in is another session
	Logon int64
	// Active is a session connected and signed in (WTSActive): a disconnected one gets no helper started, and its time
	// isn't counted as not gathered
	Active bool
	// Employee is the employee's id from the account's mark; a session of another account isn't kept
	Employee string
	// Profile is the account's profile folder, written %USERPROFILE% in the programs' paths
	Profile string
}

// Start is a helper to start, and then the one started: its lines and its end are told with it.
type Start struct {
	Session
	Gen uint64
}

// ErrGone is a line or an end of a helper whose session is no longer kept or has another helper now: the service ends
// it.
var ErrGone = errors.New("the helper's session is gone or has another helper")

type tracked struct {
	Session
	gen       uint64
	running   bool
	closing   bool      // its helper ended with it: never started into it again
	started   time.Time // its helper's start
	last      time.Time // the helper's last sample taken; zero: none since it started, or since a quiet stretch counted
	accounted time.Time // the end of the time counted for it, gathered or not
	waits     int       // the helper's ends in a row, for the wait before its next start
	retryAt   time.Time
	minute    time.Time // the start of the minute its lines are counted in
	lines     int
}

// Sessions keeps the employees' sessions and their helpers, the samples summed by a Gatherer. Safe for use by more
// than one goroutine.
type Sessions struct {
	g      *Gatherer
	mu     sync.Mutex
	s      map[uint32]*tracked
	gen    uint64
	looked time.Time // the last look
}

// NewSessions keeps the sessions, their samples summed by g.
func NewSessions(g *Gatherer) *Sessions { return &Sessions{g: g, s: map[uint32]*tracked{}} }

// Look takes the sessions as read at now (time.Now(), its monotonic reading kept), counts as not gathered the time of
// the employees' active sessions whose helper gives no samples, and gives the helpers to start: each one's Ended (or
// its lines) follows. A look more than three LookEvery after the last one counts nothing: the computer slept, or the
// service didn't run.
func (ss *Sessions) Look(now time.Time, list []Session) []Start {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	gap := now.Sub(ss.looked)
	awake := !ss.looked.IsZero() && gap >= 0 && gap <= 3*LookEvery
	ss.looked = now
	seen := map[uint32]bool{}
	for _, s := range list {
		if s.Employee == "" {
			continue
		}
		seen[s.ID] = true
		t := ss.s[s.ID]
		if t == nil || t.Logon != s.Logon || t.Employee != s.Employee {
			if t != nil {
				ss.g.Ended(s.ID)
			}
			ss.s[s.ID] = &tracked{Session: s, accounted: now}
			continue
		}
		t.Active, t.Profile = s.Active, s.Profile
	}
	for id := range ss.s {
		if !seen[id] {
			delete(ss.s, id)
			ss.g.Ended(id)
		}
	}
	var starts []Start
	for _, t := range ss.s {
		switch {
		case !t.Active || t.closing: // disconnected, or signing out
			t.accounted = now
		case t.running && now.Sub(later(t.last, t.started)) <= 2*Step: // gathering, or its helper just started
		case t.running && now.Sub(t.accounted) <= QuietLong: // quiet a while: counted when it ends
		default: // no helper, or one quiet long: not gathered since the time counted last
			if awake && now.Sub(t.accounted) > 0 {
				ss.g.NotGathered(t.Employee, now, now.Sub(t.accounted))
			}
			t.accounted, t.last = now, time.Time{}
			ss.g.Ended(t.ID) // its next sample counts no time before it
		}
		if t.Active && !t.running && !t.closing && !now.Before(t.retryAt) {
			ss.gen++
			t.gen, t.running, t.started, t.last = ss.gen, true, now, time.Time{}
			starts = append(starts, Start{t.Session, t.gen})
		}
	}
	return starts
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (ss *Sessions) helper(st Start) (*tracked, error) {
	t := ss.s[st.ID]
	if t == nil || t.gen != st.Gen || !t.running {
		return nil, ErrGone
	}
	return t, nil
}

// Line takes a line of a helper, read at at; locked is the service's own reading of the session's lock. An error
// (ErrGone, a line not of the sample's shape, more than MaxLines in a minute) is the service's to end the helper.
func (ss *Sessions) Line(st Start, line []byte, at time.Time, locked bool) error {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	t, err := ss.helper(st)
	if err != nil {
		return err
	}
	if t.minute.IsZero() || at.Sub(t.minute) >= time.Minute {
		t.minute, t.lines = at, 0
	}
	if t.lines++; t.lines > MaxLines {
		return fmt.Errorf("more than %d lines in a minute", MaxLines)
	}
	s, err := ParseSample(line)
	if err != nil {
		return err
	}
	s.Program = UserPath(s.Program, t.Profile)
	if !ss.g.Take(t.ID, t.Employee, locked, at, s) {
		return nil // too soon after the last
	}
	// The time the Gatherer counted for it, gathered: at most Step after a sample taken, none after none
	var cover time.Duration
	if !t.last.IsZero() {
		cover = min(at.Sub(t.last), Step)
	}
	if gap := at.Sub(t.accounted); gap-cover > 2*Step && gap <= 3*LookEvery {
		ss.g.NotGathered(t.Employee, at.Add(-cover), gap-cover)
	}
	t.accounted, t.last = at, at
	return nil
}

// Ended tells a helper's end at at, with its exit code (a start that failed: the code 0), and gives the wait after
// which a look starts it again (0: not again, its session closing or gone).
func (ss *Sessions) Ended(st Start, code uint32, at time.Time) time.Duration {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	t, err := ss.helper(st)
	if err != nil {
		return 0
	}
	t.running, t.last = false, time.Time{}
	ss.g.Ended(t.ID)
	if code == ExitSignedOut || code == ExitClosing { // nor is the stretch before it counted
		t.closing, t.accounted = true, at
		return 0
	}
	if gap := at.Sub(t.accounted); gap > 2*Step && gap <= 3*LookEvery {
		ss.g.NotGathered(t.Employee, at, gap)
	}
	t.accounted = at
	if at.Sub(t.started) >= RanLong {
		t.waits = 0
	}
	wait := min(FirstWait<<min(t.waits, 10), MaxWait)
	t.waits++
	t.retryAt = at.Add(wait)
	return wait
}

// Running gives the helpers running, as started.
func (ss *Sessions) Running() []Start {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	var r []Start
	for _, t := range ss.s {
		if t.running {
			r = append(r, Start{t.Session, t.gen})
		}
	}
	return r
}
