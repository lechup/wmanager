package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/verify"
)

// The signed jobs (stage 5a, docs/architecture.md "Single jobs", docs/agent.md "Single jobs"): the server hands a
// computer the jobs waiting for it at its polls; the agent runs one only when
//   - it checks against the company's chain: signed by an administrator, or by a person with the right "jobs" for
//     the computers and secrets it names (their units, in the state held);
//   - it names this computer;
//   - its time has come and isn't past: the agent's time is at least the newest signing time it has seen (its
//     floor), so a clock that went back doesn't revive an expired job; the floor rises only from statements at most
//     24 hours ahead of its own clock;
//   - this computer hasn't run its id before: the id is written down before the job starts, and forgotten only when
//     the floor is 60 days past the job's expiry.
// It fetches the job's script (by its hash) and secrets (each checked against the state's hash), runs it with the
// Runner, and tells the server when it starts, its output as it comes (secrets masked) and how it ended.

// JobsFile is what the agent keeps of the jobs: its time floor, and the ids it ran.
const JobsFile = "jobs.json"

// The limits of the jobs on a computer.
const (
	MaxRunning  = 4                   // jobs running at once; the next wait for one to end
	FloorAhead  = 24 * time.Hour      // a signing time further ahead of the clock doesn't raise the floor
	ForgetAfter = 60 * 24 * time.Hour // past a job's expiry (by the floor), its id is forgotten
	flushEvery  = 2 * time.Second     // the output is given the server at least this often
	flushAt     = 32 << 10            // or once this much is waiting
)

// Runner runs a job's script: as SYSTEM, or in the signed-in user's session, with its secrets, until its time limit.
// It gives the output as it comes to out (whole lines when it can), and returns the exit code (nil when the script
// didn't run to its end: its time was up, or it couldn't start).
type Runner interface {
	Run(ctx context.Context, r JobRun, out func(string)) (exitCode *int, err error)
}

// UserRunner is a Runner that runs jobs as the person signed in: SignedIn says whether there is one now. A job run
// as the user waits for one before it is written down and takes a place (checked again when one signs in).
type UserRunner interface {
	SignedIn() bool
}

// UserWait is how often a job run as the user looks for a person signed in, while it waits for one.
var UserWait = 30 * time.Second

// JobRun is a job as the Runner runs it.
type JobRun struct {
	ID      string
	Script  []byte            // checked against the job's hash
	RunAs   string            // "system" or "user"
	Expires time.Time         // a job run as the user waits for a person to sign in until then
	Params  map[string]string // an action's parameters, or a job's values (31a), checked: WMANAGER_PARAM_<NAME> in its environment
	// File is where an action run as SYSTEM may leave a file for the server (WMANAGER_ACTION_FILE: the diagnostics
	// bundle), or "".
	File    string
	Secrets map[string]string // by the state's names, checked against its hashes
	Limit   time.Duration
}

type jobsKept struct {
	Floor time.Time            `json:"floor"`
	Seen  map[string]time.Time `json:"seen"` // job id -> its expiry
	// Running are the jobs started and not ended: one left here when the agent starts again was cut short (the
	// computer shut down, the agent stopped or crashed), and the server is told so.
	Running map[string]time.Time `json:"running,omitempty"`
	// Stopped are the jobs a signed stop for this computer named before they ran (or came): refused when they do.
	Stopped map[string]keptStop `json:"stopped,omitempty"`
	// Actions are the runs of the actions approved in advance: each one's in the last hour, the requests taken.
	Actions actionRecord `json:"actions,omitzero"`
}

// keptStop is who signed a stop (an administrator, or a person: their name), kept until the job it names can't run.
type keptStop struct {
	By     string    `json:"by"`
	Person bool      `json:"person,omitempty"`
	Until  time.Time `json:"until"`
}

func (k keptStop) signer() verify.Signer {
	if k.Person {
		return verify.Signer{Name: k.By, Person: &verify.Person{Name: k.By}}
	}
	return verify.Signer{Name: k.By}
}

// stoppedPrefix marks why a job doesn't run: a signed stop (its run told as stopped, not refused).
const stoppedPrefix = "stopped: "

// jobs is the agent's state of the jobs (under its own lock: a job runs while the agent polls).
type jobs struct {
	mu             sync.Mutex
	loaded         bool
	broken         error // JobsFile couldn't be read: no job runs (one could run twice)
	orphans        []string
	kept           jobsKept
	after          int64                         // the seq of the job handed last
	stops          int64                         // the seq of the stop handed last
	actions        int64                         // the seq of the action handed last
	signers        map[string]verify.Signer      // who signed the jobs checked (for a person's stop: only their own jobs)
	cancels        map[string]context.CancelFunc // the jobs running: ended by a stop
	stopped        map[string]string             // the jobs running a stop ended: by whom
	saidWait       map[string]bool               // the jobs waiting for a sign-in said in the log
	waiting        map[string]bool               // ids whose start time hasn't come: a timer runs them
	running        map[string]struct{}           // ids running now
	actionsRunning int                           // actions running now (the restart in the window waits for them)
	slots          chan struct{}
	fetches        chan struct{} // jobs fetching their script and secrets
	wg             sync.WaitGroup
}

func (a *Agent) jobsState() *jobs {
	a.jobsOnce.Do(func() {
		a.jobs = &jobs{waiting: map[string]bool{}, running: map[string]struct{}{}, slots: make(chan struct{}, MaxRunning),
			fetches: make(chan struct{}, 2), signers: map[string]verify.Signer{}, cancels: map[string]context.CancelFunc{},
			stopped: map[string]string{}, saidWait: map[string]bool{}}
	})
	return a.jobs
}

func (a *Agent) now() time.Time {
	if a.Clock != nil {
		return a.Clock()
	}
	return time.Now()
}

// loadJobs reads JobsFile once: none is no floor and nothing run; one that can't be read stops the jobs (a job run
// before would run again), and is read again at the next check (a lock held a while, say). Under j.mu.
func (a *Agent) loadJobs(j *jobs) {
	if j.loaded && j.broken == nil {
		return
	}
	j.loaded = true
	var kept jobsKept
	if err := read(a.Dir, JobsFile, &kept); err != nil && !errors.Is(err, os.ErrNotExist) {
		if j.broken == nil {
			a.Log.Error("the jobs' record can't be read: no job runs until it can", "file", JobsFile, "err", err)
		}
		j.broken, j.kept = err, jobsKept{}
		return
	}
	j.broken, j.kept = nil, kept
	if j.kept.Seen == nil {
		j.kept.Seen = map[string]time.Time{}
	}
	if j.kept.Running == nil {
		j.kept.Running = map[string]time.Time{}
	}
	if j.kept.Stopped == nil {
		j.kept.Stopped = map[string]keptStop{}
	}
	for id := range j.kept.Running {
		j.orphans = append(j.orphans, id)
	}
}

// tellOrphans tells the server of the jobs cut short when the agent last stopped (once each).
func (a *Agent) tellOrphans(ctx context.Context) {
	j := a.jobsState()
	j.mu.Lock()
	a.loadJobs(j)
	orphans := j.orphans
	j.orphans = nil
	j.mu.Unlock()
	for _, id := range orphans {
		kind, run := client.Jobs, id
		if rest, ok := strings.CutPrefix(id, "action:"); ok { // an action's run
			kind, run = client.Actions, rest
		}
		err := a.Client.EndRunOf(ctx, kind, run, client.RunEnd{Status: "failed", Reason: "the agent stopped while it ran (the computer shut down, or the agent was stopped or updated): it was cut short"})
		if client.Status(err) == http.StatusConflict {
			err = nil // the server has it ended already
		}
		if err != nil {
			a.Log.Warn("couldn't tell the server of a run cut short; told at the next round", "kind", kind, "id", run, "err", err)
		}
		j.mu.Lock()
		if err != nil || j.broken != nil { // told at the next round
			j.orphans = append(j.orphans, id)
			j.mu.Unlock()
			continue
		}
		delete(j.kept.Running, id)
		if err := write(a.Dir, JobsFile, &j.kept); err != nil {
			a.Log.Warn("couldn't keep the jobs' record", "err", err)
		}
		j.mu.Unlock()
	}
}

// jobsAfter is what the poll asks after: -1 without a Runner (the server hands such an agent no jobs).
func (a *Agent) jobsAfter() int64 {
	if a.Runner == nil {
		return -1
	}
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.after
}

// stopsAfter is the seq of the stop handed last, for the poll (with jobsAfter).
func (a *Agent) stopsAfter() int64 {
	if a.Runner == nil {
		return -1
	}
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.stops
}

// takeStops takes the signed stops a poll handed: each checked against the chain (an administrator's stops any job,
// a person's only the jobs a person of their name signed: verify.MayStop), naming this computer. A job running is
// ended (its run told as stopped); one waiting for its turn or start, or not come yet, doesn't run (the stop kept
// until its job can't run any more).
func (a *Agent) takeStops(ctx context.Context, ds []client.Delivery) {
	if a.Runner == nil || len(ds) == 0 {
		return
	}
	v := a.view.Load()
	if v == nil || v.chain == nil {
		return
	}
	j := a.jobsState()
	for _, d := range ds {
		j.mu.Lock()
		if d.Seq > j.stops {
			j.stops = d.Seq
		}
		j.mu.Unlock()
		var stop *verify.Stop
		var stopper verify.Signer
		var err error
		if v.state != nil {
			stop, stopper, err = v.chain.VerifyStopFor(d.Signed, v.state)
		} else {
			stop, err = v.chain.VerifyStop(d.Signed, v.chain.AdminKeys())
			stopper = v.chain.AdminKeys()[d.Signed.Key]
		}
		if err != nil {
			a.Log.Warn("a stop refused", "why", err)
			if !a.knownStop(d.Signed) {
				a.noteRefused(RefusedStop, d.Signed, err.Error())
			}
			continue
		}
		if !slices.Contains(stop.Computers, a.Identity.Computer) {
			a.noteRefused(RefusedStop, d.Signed, "the stop doesn't name this computer")
			continue
		}
		j.mu.Lock()
		a.loadJobs(j)
		if signer, known := j.signers[stop.Job]; known && !verify.MayStop(stopper, signer) {
			j.mu.Unlock()
			a.Log.Warn("a stop of a job its signer may not stop: refused", "job", stop.Job, "by", stopper.Name)
			a.noteRefused(RefusedStop, d.Signed, "its signer ("+stopper.Name+") may not stop a job of the job's signer")
			continue
		}
		cancel, running := j.cancels[stop.Job]
		if running {
			j.stopped[stop.Job] = stopper.Name
		}
		// Kept for a job to come; an administrator's stop isn't replaced by a person's (which stops less)
		if had, ok := j.kept.Stopped[stop.Job]; j.broken == nil && !(ok && !had.Person && stopper.Person != nil) {
			j.kept.Stopped[stop.Job] = keptStop{By: stopper.Name, Person: stopper.Person != nil,
				Until: stop.SignedAt.Add(verify.MaxJobLife + ForgetAfter)}
			for id, ks := range j.kept.Stopped {
				if j.kept.Floor.After(ks.Until) {
					delete(j.kept.Stopped, id)
				}
			}
			if err := write(a.Dir, JobsFile, &j.kept); err != nil {
				a.Log.Warn("couldn't keep a stop", "job", stop.Job, "err", err)
			}
		}
		j.mu.Unlock()
		if running {
			a.Log.Info("a signed stop ends a job running", "job", stop.Job, "by", stopper.Name)
			cancel()
		} else {
			a.Log.Info("a signed stop kept: the job doesn't run", "job", stop.Job, "by", stopper.Name)
		}
	}
}

// takeJobs takes the jobs a poll handed: each checked, then run (now, or when its time comes) or refused.
func (a *Agent) takeJobs(ctx context.Context, ds []client.Delivery) {
	if a.Runner == nil {
		return
	}
	if len(ds) == 0 {
		a.tellOrphans(ctx)
		return
	}
	a.tellOrphans(ctx)
	j := a.jobsState()
	for _, d := range ds {
		j.mu.Lock()
		if d.Seq > j.after {
			j.after = d.Seq
		}
		j.mu.Unlock()
		a.takeJob(ctx, d.Signed)
	}
}

// takeJob checks a job and runs it, waits for its time, or tells the server it is refused.
func (a *Agent) takeJob(ctx context.Context, s verify.Signed) {
	job, wait, why := a.checkJob(s)
	switch {
	case job == nil && why == "":
		return // run here already, or running: nothing to tell
	case job == nil && strings.HasPrefix(why, stoppedPrefix):
		a.Log.Info("a job stopped before it ran", "why", why)
		if id := jobID(s); id != "" {
			a.endRun(ctx, id, client.RunEnd{Status: "stopped", Reason: strings.TrimPrefix(why, stoppedPrefix)})
		}
	case job == nil:
		a.Log.Warn("a job refused", "why", why)
		if id := jobID(s); id != "" {
			a.endRun(ctx, id, client.RunEnd{Status: "refused", Reason: why})
		}
	case wait > 0:
		j := a.jobsState()
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.waiting[job.ID] {
			return
		}
		j.waiting[job.ID] = true
		a.Log.Info("a job waits for its time", "job", job.ID, "in", wait.Round(time.Second))
		time.AfterFunc(wait, func() {
			j.mu.Lock()
			delete(j.waiting, job.ID)
			j.mu.Unlock()
			if ctx.Err() == nil {
				a.takeJob(ctx, s) // checked again at its time
			}
		})
	case job.RunAs == "user" && !a.userSignedIn():
		// Nobody signed in: it waits for a person, not yet written down nor taking a place, checked again whole
		j := a.jobsState()
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.waiting[job.ID] {
			return
		}
		j.waiting[job.ID] = true
		if !j.saidWait[job.ID] { // once: it looks again every 30 seconds
			j.saidWait[job.ID] = true
			a.Log.Info("a job waits for a person to sign in", "job", job.ID, "until", job.Expires)
		}
		time.AfterFunc(UserWait, func() {
			j.mu.Lock()
			delete(j.waiting, job.ID)
			j.mu.Unlock()
			if ctx.Err() == nil {
				a.takeJob(ctx, s)
			}
		})
	default:
		a.startJob(ctx, s, job)
	}
}

// userSignedIn says whether a person is signed in to run a job as (a Runner that can't tell: as if one were).
func (a *Agent) userSignedIn() bool {
	if ur, ok := a.Runner.(UserRunner); ok {
		return ur.SignedIn()
	}
	return true
}

// raiseFloor raises the jobs' time floor to a statement's signing time verified (a mark's), at most FloorAhead past the
// agent's clock, as a job and the state held raise it.
func (a *Agent) raiseFloor(at time.Time) {
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	a.loadJobs(j)
	if j.broken != nil || !at.After(j.kept.Floor) || at.After(a.now().Add(FloorAhead)) {
		return
	}
	j.kept.Floor = at
	if err := write(a.Dir, JobsFile, &j.kept); err != nil {
		a.Log.Warn("couldn't keep the jobs' time floor", "err", err)
	}
}

func stateSigned(st *verify.State) time.Time {
	if st == nil {
		return time.Time{}
	}
	return st.SignedAt
}

// knownJob says whether a job (its id read without a check) ran here or runs: a refusal of it now is its signer's
// removal since (an administrator left, a key replaced), not a statement refused.
func (a *Agent) knownJob(s verify.Signed) bool {
	id := jobID(s)
	if id == "" {
		return false
	}
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	a.loadJobs(j)
	_, seen := j.kept.Seen[id]
	_, running := j.running[id]
	return seen || running
}

// knownStop says whether a stop (read without a check) names a job a stop was kept for: one taken before, handed again
// at the agent's start (the server hands an agent started anew the stops of the last days), its signer removed since.
func (a *Agent) knownStop(s verify.Signed) bool {
	st, err := verify.ParseStop(s.Statement)
	if err != nil {
		return false
	}
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	a.loadJobs(j)
	_, kept := j.kept.Stopped[st.Job]
	return kept
}

func jobID(s verify.Signed) string {
	if j, err := verify.ParseJob(s.Statement); err == nil {
		return j.ID
	}
	return ""
}

// checkJob checks a job against the chain and the state held: the job to run (and how long until its start), or why
// it is refused ("" with no job: it ran here already, or runs now).
func (a *Agent) checkJob(s verify.Signed) (*verify.Job, time.Duration, string) {
	return a.checkJobAgain(s, false)
}

// checkJobAgain is checkJob; again (a job written down, about to run) leaves out that it ran here.
func (a *Agent) checkJobAgain(s verify.Signed, again bool) (*verify.Job, time.Duration, string) {
	v := a.view.Load()
	if v == nil || v.chain == nil {
		return nil, 0, "no chain held"
	}
	chain, st := v.chain, v.state
	var job *verify.Job
	var signer verify.Signer
	var err error
	if st != nil {
		job, signer, err = chain.VerifyJobFor(s, st)
	} else {
		job, err = chain.VerifyJob(s, chain.AdminKeys())
		signer = chain.AdminKeys()[s.Key]
	}
	if err != nil {
		if !again && !a.knownJob(s) { // checked again, or one taken before: its signer removed since, no statement refused
			what := RefusedJob
			if jobID(s) == "" {
				what = RefusedStatement
			}
			a.noteRefused(what, s, err.Error())
		}
		return nil, 0, err.Error()
	}
	if !slices.Contains(job.Computers, a.Identity.Computer) {
		if !again {
			a.noteRefused(RefusedJob, s, "the job doesn't name this computer")
		}
		return nil, 0, "the job doesn't name this computer"
	}
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	a.loadJobs(j)
	if j.broken != nil {
		return nil, 0, "the agent can't read its record of the jobs run (" + JobsFile + "): " + j.broken.Error()
	}
	if !again {
		if _, ok := j.running[job.ID]; ok {
			return nil, 0, ""
		}
		if _, ok := j.kept.Seen[job.ID]; ok {
			return nil, 0, ""
		}
	}
	j.signers[job.ID] = signer
	if ks, ok := j.kept.Stopped[job.ID]; ok && verify.MayStop(ks.signer(), signer) {
		return nil, 0, stoppedPrefix + "a signed stop by " + ks.By + " came before it ran"
	}
	// The floor rises from what the agent verified, signed at most a day ahead of its clock: the job, the state held,
	// and the computer's mark held
	clock := a.now()
	raised := false
	var markAt time.Time
	if u := a.markFloor.Load(); u != 0 {
		markAt = time.Unix(u, 0)
	}
	for _, at := range []time.Time{job.SignedAt, stateSigned(st), markAt} {
		if at.After(j.kept.Floor) && !at.After(clock.Add(FloorAhead)) {
			j.kept.Floor, raised = at, true
		}
	}
	if raised {
		if err := write(a.Dir, JobsFile, &j.kept); err != nil {
			a.Log.Warn("couldn't keep the jobs' time floor", "err", err)
		}
	}
	now := clock
	if j.kept.Floor.After(now) {
		now = j.kept.Floor
	}
	if !now.Before(job.Expires) {
		return nil, 0, fmt.Sprintf("expired at %s (this computer's time is %s)", job.Expires.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if now.Before(job.StartAfter) {
		return job, job.StartAfter.Sub(now), ""
	}
	return job, 0, ""
}

// startJob writes the job's id down, then runs it on its own (at most MaxRunning at once), checked again once its
// turn comes: a job waiting for a free place may have expired meanwhile, or its signer been removed.
func (a *Agent) startJob(ctx context.Context, s verify.Signed, job *verify.Job) {
	j := a.jobsState()
	j.mu.Lock()
	a.loadJobs(j)
	if _, ok := j.kept.Seen[job.ID]; ok || j.broken != nil {
		j.mu.Unlock()
		return
	}
	j.kept.Seen[job.ID] = job.Expires
	j.kept.Running[job.ID] = time.Now().UTC()
	for id, exp := range j.kept.Seen { // the ids the floor is long past
		if j.kept.Floor.Sub(exp) > ForgetAfter {
			delete(j.kept.Seen, id)
		}
	}
	err := write(a.Dir, JobsFile, &j.kept)
	if err != nil {
		delete(j.kept.Seen, job.ID)
		delete(j.kept.Running, job.ID)
		j.mu.Unlock()
		a.Log.Error("a job not run: its id couldn't be written down", "job", job.ID, "err", err)
		a.endRun(ctx, job.ID, client.RunEnd{Status: "failed", Reason: "the agent couldn't write the job's id down: " + err.Error()})
		return
	}
	j.running[job.ID] = struct{}{}
	j.wg.Add(1)
	j.mu.Unlock()
	go func() {
		defer j.wg.Done()
		defer func() {
			j.mu.Lock()
			delete(j.running, job.ID)
			delete(j.kept.Running, job.ID)
			if err := write(a.Dir, JobsFile, &j.kept); err != nil {
				a.Log.Warn("couldn't keep the jobs' record", "err", err)
			}
			j.mu.Unlock()
		}()
		tell := context.WithoutCancel(ctx) // the end is told even as the agent stops
		for {
			select {
			case j.slots <- struct{}{}:
			case <-ctx.Done():
				a.endRun(tell, job.ID, client.RunEnd{Status: "failed", Reason: "the agent stopped before it ran"})
				return
			}
			again, wait, why := a.checkJobAgain(s, true)
			if again == nil {
				<-j.slots
				status := "refused"
				if strings.HasPrefix(why, stoppedPrefix) {
					status, why = "stopped", strings.TrimPrefix(why, stoppedPrefix)
				}
				a.Log.Warn("a job not run when its turn came", "job", job.ID, "why", why)
				a.endRun(tell, job.ID, client.RunEnd{Status: status, Reason: why})
				return
			}
			if wait <= 0 {
				a.runJob(ctx, s, job)
				<-j.slots
				return
			}
			<-j.slots // its start hasn't come (the clock went back meanwhile): it waits for it, its place free
			select {
			case <-ctx.Done():
				a.endRun(tell, job.ID, client.RunEnd{Status: "failed", Reason: "the agent stopped before it ran"})
				return
			case <-time.After(min(wait, time.Minute)):
			}
		}
	}()
}

// runJob runs a job checked and written down: the server told, its script and secrets fetched and checked, the
// output given as it comes, the end told.
func (a *Agent) runJob(parent context.Context, s verify.Signed, job *verify.Job) {
	start := time.Now()
	tell := context.WithoutCancel(parent) // the output and the end are told even as the agent stops
	// From here a signed stop ends it (its fetching too; the last check below refuses it then)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	j := a.jobsState()
	j.mu.Lock()
	j.cancels[job.ID] = cancel
	j.mu.Unlock()
	defer func() { j.mu.Lock(); delete(j.cancels, job.ID); delete(j.stopped, job.ID); j.mu.Unlock() }()
	fail := func(why string) {
		a.Log.Warn("a job failed", "job", job.ID, "why", why)
		a.endRun(tell, job.ID, client.RunEnd{Status: "failed", Reason: why, TookMs: time.Since(start).Milliseconds()})
	}
	// A reset's start is told only as its script starts, and it runs only once the server has it (v1.3, 31): the
	// server marks the computer then, its keys deleted, so a fetch that fails or waits marks nothing
	reset := job.Item == ResetItem
	tellStart := func() bool {
		switch err := a.Client.StartRun(ctx, job.ID); {
		case client.Status(err) == http.StatusConflict:
			a.Log.Warn("a job the server no longer has waiting: not run", "job", job.ID)
			return false
		case err != nil && reset: // refused, not failed: the server takes a mark its start may have set off at once
			why := "the server couldn't be told the reset starts, which it marks the computer at: not run (" + err.Error() + ")"
			a.Log.Warn("a reset not run", "job", job.ID, "why", why)
			a.endRun(tell, job.ID, client.RunEnd{Status: "refused", Reason: why, TookMs: time.Since(start).Milliseconds()})
			return false
		case err != nil:
			a.Log.Warn("couldn't tell the server a job starts; it runs", "job", job.ID, "err", err)
		}
		return true
	}
	if !reset && !tellStart() {
		return
	}
	// Its script and secrets, 2 jobs' at a time (the server gives a computer 2 files at once), asked again while the
	// server is busy
	var script bytes.Buffer
	var secrets map[string]string
	// j: the jobs' state (above)
	select {
	case j.fetches <- struct{}{}:
	case <-ctx.Done():
		fail("the agent stopped before it ran")
		return
	}
	err := a.retry(ctx, job, func() error {
		script.Reset()
		_, err := a.Client.FileUpTo(ctx, job.Script, MaxScript, &script)
		return err
	})
	var refused error // its values and life against its script's rules (v1.3, 31a): refused, never run, its secrets not fetched
	switch h := sha256.Sum256(script.Bytes()); {
	case err != nil:
		err = fmt.Errorf("its script couldn't be fetched: %w", err)
	case hex.EncodeToString(h[:]) != job.Script:
		err = errors.New("its script isn't the one the job names")
	default:
		if refused = verify.CheckJobScript(job, script.Bytes()); refused == nil {
			secrets, err = a.jobSecrets(ctx, job)
		}
	}
	<-j.fetches
	if refused != nil {
		why := strings.TrimPrefix(refused.Error(), verify.ErrStatement.Error()+": ")
		a.Log.Warn("a job refused: its values or life against its script's rules", "job", job.ID, "why", why)
		a.endRun(tell, job.ID, client.RunEnd{Status: "refused", Reason: why, TookMs: time.Since(start).Milliseconds()})
		return
	}
	if err != nil {
		fail(err.Error())
		return
	}
	// Checked once more as it starts: the fetching may have taken until past its time
	if again, wait, why := a.checkJobAgain(s, true); again == nil || wait > 0 {
		status := "refused"
		switch {
		case why == "":
			why = "its start is to come again by this computer's time"
		case strings.HasPrefix(why, stoppedPrefix):
			status, why = "stopped", strings.TrimPrefix(why, stoppedPrefix)
		}
		a.Log.Warn("a job not run as it was to start", "job", job.ID, "why", why)
		a.endRun(tell, job.ID, client.RunEnd{Status: status, Reason: why, TookMs: time.Since(start).Milliseconds()})
		return
	}
	var resetAt int64
	if reset {
		if !tellStart() {
			return
		}
		resetAt = a.now().UnixNano()
		a.resetAt.Store(resetAt)
	}
	a.Log.Info("a job runs", "job", job.ID, "run_as", job.RunAs, "limit", job.Limit)
	out := newRunOutput(a, tell, job.ID, secrets)
	code, err := a.Runner.Run(ctx, JobRun{ID: job.ID, Script: script.Bytes(), RunAs: job.RunAs, Secrets: secrets,
		Params: job.Values, Limit: time.Duration(job.Limit) * time.Second, Expires: job.Expires}, out.add)
	if reset && code != nil && *code != 0 { // the script says it didn't start the reset: the keys given again
		a.resetAt.CompareAndSwap(resetAt, 0)
	}
	j.mu.Lock()
	stoppedBy, stopped := j.stopped[job.ID]
	delete(j.stopped, job.ID)
	j.mu.Unlock()
	out.close()
	took := time.Since(start).Milliseconds()
	if stopped && code == nil {
		why := "a signed stop by " + stoppedBy + " ended it"
		a.Log.Info("a job stopped", "job", job.ID, "by", stoppedBy)
		a.endRun(tell, job.ID, client.RunEnd{Status: "stopped", Reason: why, TookMs: took})
		a.jobLog(job, out.lines(), nil, why)
		return
	}
	if parent.Err() != nil && code == nil { // the agent stopping ended it
		err = errors.New("the agent stopped while it ran (the computer shutting down, or the agent stopped or updated): it was ended")
	}
	why := ""
	if err != nil {
		why = mask(err.Error(), secrets)
	}
	switch {
	case code != nil:
		a.Log.Info("a job ended", "job", job.ID, "exit_code", *code)
		a.endRun(tell, job.ID, client.RunEnd{Status: "done", ExitCode: code, TookMs: took})
	case err != nil:
		a.Log.Warn("a job failed", "job", job.ID, "why", why)
		a.endRun(tell, job.ID, client.RunEnd{Status: "failed", Reason: why, TookMs: took})
	default:
		why = "it didn't end"
		a.endRun(tell, job.ID, client.RunEnd{Status: "failed", Reason: why, TookMs: took})
	}
	a.jobLog(job, out.lines(), code, why)
}

// jobSecrets are the values of the secrets the job names, fetched and each checked against the hash of the state
// held: a job doesn't run without all of them.
func (a *Agent) jobSecrets(ctx context.Context, job *verify.Job) (map[string]string, error) {
	out := map[string]string{}
	if len(job.Secrets) == 0 {
		return out, nil
	}
	var st *verify.State
	if v := a.view.Load(); v != nil {
		st = v.state
	}
	if st == nil {
		return nil, errors.New("its secrets: no state held to check them against")
	}
	var given []client.Secret
	err := a.retry(ctx, job, func() error {
		var err error
		given, err = a.Client.JobSecrets(ctx, job.ID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("its secrets couldn't be fetched: %w", err)
	}
	for _, s := range given {
		want, ok := st.Secrets[s.Name]
		if !ok || !slices.Contains(job.Secrets, s.Name) || out[s.Name] != "" {
			continue
		}
		if verify.SecretHash(st.Company, s.Name, s.Salt, s.Value) == want && utf8.Valid(s.Value) {
			out[s.Name] = string(s.Value)
		}
	}
	for _, name := range job.Secrets {
		if _, ok := out[name]; !ok {
			return nil, fmt.Errorf("its secret %s has no value that checks against the state held", name)
		}
	}
	return out, nil
}

// endRun tells the server how a run ended: an error when it couldn't be told (not when the server has no such run).
func (a *Agent) endRun(ctx context.Context, job string, e client.RunEnd) error {
	err := a.Client.EndRun(ctx, job, e)
	if err != nil && client.Status(err) != http.StatusConflict {
		a.Log.Warn("couldn't tell the server how a job ended", "job", job, "err", err)
		return err
	}
	return nil
}

// MaxScript is the largest script of a job fetched (kept in memory, two fetched at once): twice what the panel
// takes typed (8 MiB), far more than a person signing a job reads whole. One larger fails, its size named.
var MaxScript int64 = 16 << 20

// passing says whether an error may pass: the server busy (429), down (5xx), or out of reach. A file that isn't its
// hash, or too large, or any other answer, won't.
func passing(err error) bool {
	if st := client.Status(err); st != 0 {
		return st == http.StatusTooManyRequests || st >= 500
	}
	var ue *url.Error
	var ne net.Error
	return errors.As(err, &ue) || errors.As(err, &ne)
}

// jobTime is the agent's time for its jobs: its clock, or its floor when that is later.
func (a *Agent) jobTime() time.Time {
	now := a.now()
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.kept.Floor.After(now) {
		return j.kept.Floor
	}
	return now
}

// retry calls fn until it is done, or fails for good: a server busy (429), down (5xx) or out of reach is asked again,
// a while later each time, until the job expires (by the agent's time) or the agent stops. A job's id is written down
// before it runs: one failed for a passing reason would never run.
func (a *Agent) retry(ctx context.Context, job *verify.Job, fn func() error) error {
	wait := 2 * time.Second
	for {
		err := fn()
		if err == nil || !passing(err) {
			return err
		}
		if !a.jobTime().Add(wait).Before(job.Expires) {
			return fmt.Errorf("%w (asked again until it expired)", err)
		}
		a.Log.Info("the server can't give a job's part now; asking again", "job", job.ID, "err", err, "in", wait)
		select {
		case <-ctx.Done():
			return err
		case <-time.After(jitter(wait)):
		}
		wait = min(2*wait, time.Minute)
	}
}

// mask hides the secrets' values in text, the longest first (one may hold another).
func mask(text string, secrets map[string]string) string {
	values := slices.Collect(maps.Values(secrets))
	slices.SortFunc(values, func(a, b string) int { return len(b) - len(a) })
	for _, v := range values {
		if v != "" {
			text = strings.ReplaceAll(text, v, "***")
		}
	}
	return text
}

// The most of a run's output the agent keeps for the log (Loki): past it, the lines are counted only.
const (
	logLines = 20_000
	logBytes = 2 << 20
)

// runOutput gathers a run's output and gives it to the server, in order: whole lines, secrets masked, at least every
// flushEvery or flushAt bytes; once the server keeps no more (its 1 MB), or can't be reached, only the log has them.
type runOutput struct {
	a       *Agent
	ctx     context.Context
	kind    string // client.Jobs or client.Actions
	job     string
	secrets map[string]string
	send    sync.Mutex // one flush at a time: the chunks reach the server in order
	mu      sync.Mutex
	partial string   // a line not ended yet
	ready   []string // whole lines, masked, not given yet
	size    int
	all     []string // the lines for the log, masked, up to logLines and logBytes
	allSize int
	more    int  // the lines past those
	longest int  // the longest secret's value, in bytes
	cut     bool // the server takes no more: the rest is only logged
	stop    chan struct{}
	done    chan struct{}
}

func newRunOutput(a *Agent, ctx context.Context, job string, secrets map[string]string) *runOutput {
	return newRunOutputOf(a, ctx, client.Jobs, job, secrets)
}

// newRunOutputOf is newRunOutput for a run of the kind (a job's or an action's).
func newRunOutputOf(a *Agent, ctx context.Context, kind, job string, secrets map[string]string) *runOutput {
	o := &runOutput{a: a, ctx: ctx, kind: kind, job: job, secrets: secrets, stop: make(chan struct{}), done: make(chan struct{}), longest: 1}
	for _, v := range secrets {
		o.longest = max(o.longest, len(v))
	}
	go func() {
		defer close(o.done)
		t := time.NewTicker(flushEvery)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				o.flush(false)
			case <-o.stop:
				o.flush(true)
				return
			}
		}
	}()
	return o
}

func (o *runOutput) add(text string) {
	o.mu.Lock()
	o.partial += text
	for {
		i := strings.IndexByte(o.partial, '\n')
		if i < 0 {
			break
		}
		o.line(o.partial[:i])
		o.partial = o.partial[i+1:]
	}
	if len(o.partial) > flushAt { // a line that doesn't end: given in parts, a secret's value not cut in two
		m := mask(o.partial, o.secrets)
		cut := len(m) - (o.longest - 1)
		for cut > 0 && cut < len(m) && !utf8.RuneStart(m[cut]) {
			cut--
		}
		if cut > 0 {
			o.line(m[:cut])
			o.partial = m[cut:]
		}
	}
	big := o.size >= flushAt
	o.mu.Unlock()
	if big {
		o.flush(false)
	}
}

// line keeps one line, masked. Under o.mu.
func (o *runOutput) line(l string) {
	l = mask(strings.TrimRight(l, "\r"), o.secrets)
	if !o.cut {
		o.ready = append(o.ready, l)
		o.size += len(l) + 1
	}
	if len(o.all) < logLines && o.allSize+len(l) <= logBytes {
		o.all = append(o.all, l)
		o.allSize += len(l) + 1
	} else {
		o.more++
	}
}

// flush gives the server the lines waiting (with the last part of a line too, at the end).
func (o *runOutput) flush(last bool) {
	o.send.Lock()
	defer o.send.Unlock()
	o.mu.Lock()
	if last && o.partial != "" {
		o.line(o.partial)
		o.partial = ""
	}
	lines := o.ready
	o.ready, o.size = nil, 0
	cut := o.cut
	o.mu.Unlock()
	if len(lines) == 0 || cut {
		return
	}
	text := strings.Join(lines, "\n") + "\n"
	for len(text) > 0 {
		n := min(len(text), 60<<10)
		for n < len(text) && !utf8.RuneStart(text[n]) {
			n--
		}
		err := o.a.Client.RunOutputOf(o.ctx, o.kind, o.job, text[:n])
		if client.Status(err) == http.StatusRequestEntityTooLarge { // the server keeps no more of it
			o.mu.Lock()
			o.cut = true
			o.ready, o.size = nil, 0
			o.mu.Unlock()
			return
		}
		if err != nil {
			o.a.Log.Warn("couldn't give the server a job's output; the rest goes to the log only", "job", o.job, "err", err)
			o.mu.Lock()
			o.cut = true
			o.ready, o.size = nil, 0
			o.mu.Unlock()
			return
		}
		text = text[n:]
	}
}

func (o *runOutput) close() {
	close(o.stop)
	<-o.done
}

// lines are the lines for the log, and a last one saying how many more there were.
func (o *runOutput) lines() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := slices.Clone(o.all)
	if o.more > 0 {
		out = append(out, fmt.Sprintf("(%d more lines, not logged)", o.more))
	}
	return out
}

// jobLog leaves a job's output and end in the outbox as a Loki batch, as a group job's lines go (labels job
// "signed-job", task the job's id): the agent gives it the server with the payload's. why is why it failed (masked).
func (a *Agent) jobLog(job *verify.Job, lines []string, code *int, why string) {
	if a.Outbox == "" {
		return
	}
	end := "End: " + why
	level := "error"
	switch {
	case code != nil && *code == 0:
		end, level = "End: exit code 0", "info"
	case code != nil:
		end = fmt.Sprintf("End: exit code %d", *code)
	}
	now := time.Now()
	type stream struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	}
	labels := func(level string) map[string]string {
		return map[string]string{"service_name": "wmanager", "job": "signed-job", "level": level, "task": job.ID}
	}
	out := stream{Stream: labels("info")}
	for i, l := range lines {
		if l == "" {
			continue
		}
		if len(l) > 2000 {
			l = l[:2000] + "..."
		}
		out.Values = append(out.Values, [2]string{fmt.Sprint(now.UnixNano() - int64(len(lines)-i)), strings.ToValidUTF8(l, "?")})
	}
	streams := []stream{{Stream: labels(level), Values: [][2]string{{fmt.Sprint(now.UnixNano()), end}}}}
	if len(out.Values) > 0 {
		streams = append(streams, out)
	}
	b, merr := json.Marshal(map[string]any{"streams": streams})
	if merr != nil {
		return
	}
	name := strings.Replace(now.UTC().Format("20060102150405.000"), ".", "", 1) + "-signed-job.json"
	if err := os.MkdirAll(a.Outbox, 0o700); err != nil {
		return
	}
	if err := writeRaw(a.Outbox, name, b); err != nil {
		a.Log.Warn("couldn't leave a job's lines for the logs", "job", job.ID, "err", err)
	}
}

// waitJobs waits up to d for the jobs running to end (the agent stopping: they are ended, and tell it).
func (a *Agent) waitJobs(d time.Duration) {
	j := a.jobsState() // made by the poll's goroutine or the restart's: through the sync.Once only
	done := make(chan struct{})
	go func() { j.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
	}
}
