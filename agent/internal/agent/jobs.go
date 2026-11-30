package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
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

// JobRun is a job as the Runner runs it.
type JobRun struct {
	ID      string
	Script  []byte            // checked against the job's hash
	RunAs   string            // "system" or "user"
	Secrets map[string]string // by the state's names, checked against its hashes
	Limit   time.Duration
}

type jobsKept struct {
	Floor time.Time            `json:"floor"`
	Seen  map[string]time.Time `json:"seen"` // job id -> its expiry
}

// jobs is the agent's state of the jobs (under its own lock: a job runs while the agent polls).
type jobs struct {
	mu      sync.Mutex
	loaded  bool
	kept    jobsKept
	after   int64               // the seq of the job handed last
	waiting map[string]bool     // ids whose start time hasn't come: a timer runs them
	running map[string]struct{} // ids running now
	slots   chan struct{}
	wg      sync.WaitGroup
}

func (a *Agent) jobsState() *jobs {
	a.jobsOnce.Do(func() {
		a.jobs = &jobs{waiting: map[string]bool{}, running: map[string]struct{}{}, slots: make(chan struct{}, MaxRunning)}
	})
	return a.jobs
}

func (a *Agent) now() time.Time {
	if a.Clock != nil {
		return a.Clock()
	}
	return time.Now()
}

// load reads JobsFile once (none: no floor, nothing run). Under j.mu.
func (a *Agent) loadJobs(j *jobs) {
	if j.loaded {
		return
	}
	if err := read(a.Dir, JobsFile, &j.kept); err != nil {
		j.kept = jobsKept{}
	}
	if j.kept.Seen == nil {
		j.kept.Seen = map[string]time.Time{}
	}
	j.loaded = true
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

// takeJobs takes the jobs a poll handed: each checked, then run (now, or when its time comes) or refused.
func (a *Agent) takeJobs(ctx context.Context, ds []client.Delivery) {
	if a.Runner == nil || len(ds) == 0 {
		return
	}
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
	default:
		a.startJob(ctx, job)
	}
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
	v := a.view.Load()
	if v == nil || v.chain == nil {
		return nil, 0, "no chain held"
	}
	chain, st := v.chain, v.state
	var job *verify.Job
	var err error
	if st != nil {
		job, _, err = chain.VerifyJobFor(s, st)
	} else {
		job, err = chain.VerifyJob(s, chain.AdminKeys())
	}
	if err != nil {
		return nil, 0, err.Error()
	}
	if !slices.Contains(job.Computers, a.Identity.Computer) {
		return nil, 0, "the job doesn't name this computer"
	}
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	a.loadJobs(j)
	if _, ok := j.running[job.ID]; ok {
		return nil, 0, ""
	}
	if _, ok := j.kept.Seen[job.ID]; ok {
		return nil, 0, ""
	}
	clock := a.now()
	if job.SignedAt.After(j.kept.Floor) && !job.SignedAt.After(clock.Add(FloorAhead)) {
		j.kept.Floor = job.SignedAt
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

// startJob writes the job's id down, then runs it on its own (at most MaxRunning at once).
func (a *Agent) startJob(ctx context.Context, job *verify.Job) {
	j := a.jobsState()
	j.mu.Lock()
	a.loadJobs(j)
	if _, ok := j.kept.Seen[job.ID]; ok {
		j.mu.Unlock()
		return
	}
	j.kept.Seen[job.ID] = job.Expires
	for id, exp := range j.kept.Seen { // the ids the floor is long past
		if j.kept.Floor.Sub(exp) > ForgetAfter {
			delete(j.kept.Seen, id)
		}
	}
	err := write(a.Dir, JobsFile, &j.kept)
	if err != nil {
		delete(j.kept.Seen, job.ID)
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
		defer func() { j.mu.Lock(); delete(j.running, job.ID); j.mu.Unlock() }()
		select {
		case j.slots <- struct{}{}:
			defer func() { <-j.slots }()
		case <-ctx.Done():
			return
		}
		a.runJob(ctx, job)
	}()
}

// runJob runs a job checked and written down: the server told, its script and secrets fetched and checked, the
// output given as it comes, the end told.
func (a *Agent) runJob(ctx context.Context, job *verify.Job) {
	start := time.Now()
	fail := func(why string) {
		a.Log.Warn("a job failed", "job", job.ID, "why", why)
		a.endRun(ctx, job.ID, client.RunEnd{Status: "failed", Reason: why, TookMs: time.Since(start).Milliseconds()})
	}
	if err := a.Client.StartRun(ctx, job.ID); client.Status(err) == http.StatusConflict {
		a.Log.Warn("a job the server no longer has waiting: not run", "job", job.ID)
		return
	} else if err != nil {
		a.Log.Warn("couldn't tell the server a job starts; it runs", "job", job.ID, "err", err)
	}
	var script bytes.Buffer
	if _, err := a.Client.File(ctx, job.Script, &script); err != nil {
		fail("its script couldn't be fetched: " + err.Error())
		return
	}
	if h := sha256.Sum256(script.Bytes()); hex.EncodeToString(h[:]) != job.Script {
		fail("its script isn't the one the job names")
		return
	}
	secrets, err := a.jobSecrets(ctx, job)
	if err != nil {
		fail(err.Error())
		return
	}
	a.Log.Info("a job runs", "job", job.ID, "run_as", job.RunAs, "limit", job.Limit)
	out := newRunOutput(a, ctx, job.ID, secrets)
	code, err := a.Runner.Run(ctx, JobRun{ID: job.ID, Script: script.Bytes(), RunAs: job.RunAs, Secrets: secrets,
		Limit: time.Duration(job.Limit) * time.Second}, out.add)
	out.close()
	took := time.Since(start).Milliseconds()
	switch {
	case code != nil:
		a.Log.Info("a job ended", "job", job.ID, "exit_code", *code)
		a.endRun(ctx, job.ID, client.RunEnd{Status: "done", ExitCode: code, TookMs: took})
	case err != nil:
		a.Log.Warn("a job failed", "job", job.ID, "err", err)
		a.endRun(ctx, job.ID, client.RunEnd{Status: "failed", Reason: mask(err.Error(), secrets), TookMs: took})
	default:
		a.endRun(ctx, job.ID, client.RunEnd{Status: "failed", Reason: "it didn't end", TookMs: took})
	}
	a.jobLog(job, out.lines(), code, err)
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
	given, err := a.Client.JobSecrets(ctx, job.ID)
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

func (a *Agent) endRun(ctx context.Context, job string, e client.RunEnd) {
	if err := a.Client.EndRun(ctx, job, e); err != nil && client.Status(err) != http.StatusConflict {
		a.Log.Warn("couldn't tell the server how a job ended", "job", job, "err", err)
	}
}

// mask hides the secrets' values in text.
func mask(text string, secrets map[string]string) string {
	for _, v := range secrets {
		if v != "" {
			text = strings.ReplaceAll(text, v, "***")
		}
	}
	return text
}

// runOutput gathers a run's output and gives it to the server: whole lines, secrets masked, at least every
// flushEvery or flushAt bytes.
type runOutput struct {
	a       *Agent
	ctx     context.Context
	job     string
	secrets map[string]string
	mu      sync.Mutex
	partial string   // a line not ended yet
	ready   []string // whole lines, masked, not given yet
	size    int
	all     []string // every line, masked, for the log
	cut     bool     // the server took no more (or couldn't be reached): the rest is only logged
	stop    chan struct{}
	done    chan struct{}
}

func newRunOutput(a *Agent, ctx context.Context, job string, secrets map[string]string) *runOutput {
	o := &runOutput{a: a, ctx: ctx, job: job, secrets: secrets, stop: make(chan struct{}), done: make(chan struct{})}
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
	if len(o.partial) > flushAt { // a line that doesn't end: given in parts
		o.line(o.partial)
		o.partial = ""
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
	o.ready = append(o.ready, l)
	o.all = append(o.all, l)
	o.size += len(l) + 1
}

// flush gives the server the lines waiting (with the last part of a line too, at the end).
func (o *runOutput) flush(last bool) {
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
		if err := o.a.Client.RunOutput(o.ctx, o.job, text[:n]); err != nil {
			o.a.Log.Warn("couldn't give the server a job's output; the rest goes to the log only", "job", o.job, "err", err)
			o.mu.Lock()
			o.cut = true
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

func (o *runOutput) lines() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.all)
}

// jobLog leaves a job's output and end in the outbox as a Loki batch, as a group job's lines go (labels job
// "signed-job", task the job's id): the agent gives it the server with the payload's.
func (a *Agent) jobLog(job *verify.Job, lines []string, code *int, err error) {
	if a.Outbox == "" {
		return
	}
	end := "End: it didn't end"
	level := "error"
	switch {
	case code != nil && *code == 0:
		end, level = "End: exit code 0", "info"
	case code != nil:
		end = fmt.Sprintf("End: exit code %d", *code)
	case err != nil:
		end = "End: " + err.Error()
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
	name := now.UTC().Format("20060102150405.000") + "-signed-job.json"
	name = strings.Replace(name, ".", "", 1)
	if err := os.MkdirAll(a.Outbox, 0o700); err != nil {
		return
	}
	if err := writeRaw(a.Outbox, name, b); err != nil {
		a.Log.Warn("couldn't leave a job's lines for the logs", "job", job.ID, "err", err)
	}
}
