package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/verify"
)

// The actions approved in advance (stage 5b, docs/agent.md "Actions approved in advance"): the panel asks a computer
// to run one without a key, so the agent checks everything itself, against its verified state: the action is in it,
// for one of the computer's groups; the parameters fit their signed bounds; its runs on this computer in the last
// hour (kept in jobs.json) are fewer than its signed limit; each request runs once. Its script is the verified
// copy's (its hash the state's); it runs as a job does, its parameters as WMANAGER_PARAM_<NAME>. The wake action is
// the agent's own code (wake.go).

// actionRecord is what jobs.json keeps of the actions: the times each ran in the last hour, and the requests taken
// (forgotten after a day: the server expires a request in an hour).
type actionRecord struct {
	Runs  map[string][]time.Time `json:"runs,omitempty"`
	Taken map[string]time.Time   `json:"taken,omitempty"`
}

// runID is a run's id as the server makes one: 128 random bits in hex. It isn't signed, so nothing else is taken: it
// names the run's files.
var runID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (a *Agent) actionsAfter() int64 {
	if a.Runner == nil {
		return -1
	}
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.actions
}

// takeActions takes the runs of actions a poll handed: each checked, then run, or told refused (with why).
func (a *Agent) takeActions(ctx context.Context, ds []client.ActionDelivery) {
	if a.Runner == nil {
		return
	}
	j := a.jobsState()
	for _, d := range ds {
		j.mu.Lock()
		if d.Seq > j.actions {
			j.actions = d.Seq
		}
		j.mu.Unlock()
		if !runID.MatchString(d.ID) { // not the server's id: not even told (it names the run's place)
			a.Log.Warn("an action's run with an id that isn't one: refused", "action", d.Action)
			continue
		}
		act, script, w, why := a.checkAction(d)
		if act == nil {
			if why != "" {
				a.Log.Warn("an action refused", "action", d.Action, "why", why)
				a.endRunOf(ctx, client.Actions, d.ID, client.RunEnd{Status: "refused", Reason: why})
			}
			continue
		}
		j.mu.Lock()
		j.wg.Add(1)
		j.mu.Unlock()
		go func() {
			defer j.wg.Done()
			if w == nil { // (a wake goes at once, not in the slots: what it checked of the computer stays so)
				select {
				case j.slots <- struct{}{}:
					defer func() { <-j.slots }()
				case <-ctx.Done():
					return
				}
			}
			a.runAction(ctx, d, act, script, w)
		}()
	}
}

// checkAction checks a run of an action against the verified state and the record: the action and its script (or,
// the wake action's, where it sends), or why it is refused ("" with none: taken before).
func (a *Agent) checkAction(d client.ActionDelivery) (*verify.Action, []byte, *wakeTo, string) {
	v := a.view.Load()
	if v == nil || v.state == nil {
		return nil, nil, nil, "no state held"
	}
	st := v.state
	act := st.Action(d.Action)
	if act == nil {
		return nil, nil, nil, "the state held has no action " + d.Action
	}
	if !act.MayRun(st.ViewOf(a.Identity.Computer).Groups) {
		return nil, nil, nil, "the action isn't for this computer's groups"
	}
	if err := act.CheckParams(d.Params); err != nil {
		return nil, nil, nil, err.Error()
	}
	var script []byte
	var w *wakeTo
	switch {
	case act.Script == "" && act.Name == verify.WakeAction: // the agent's own (v1.4, part 17)
		// (a request taken before, or past the hour's runs, first: its checks of the computer read it now)
		if why, stop := a.actionTaken(d, act); stop {
			return nil, nil, nil, why
		}
		var why string
		if w, why = a.checkWake(st, act, d.Params); w == nil {
			return nil, nil, nil, why
		}
	case act.Script == "":
		return nil, nil, nil, "this agent doesn't do the action " + act.Name
	default: // its script, as the verified copy has it: the state's hash
		if a.Managed == "" {
			return nil, nil, nil, "no verified copy"
		}
		var err error
		script, err = os.ReadFile(filepath.Join(a.Managed, FilesFolder, filepath.FromSlash(act.Script)))
		h := sha256.Sum256(script)
		if err != nil || hex.EncodeToString(h[:]) != st.Files[act.Script] {
			return nil, nil, nil, "the verified copy doesn't have its script as the state held names it (not applied yet?)"
		}
	}
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	a.loadJobs(j)
	if j.broken != nil {
		return nil, nil, nil, "the agent can't read its record (" + JobsFile + "): " + j.broken.Error()
	}
	rec := &j.kept.Actions
	if rec.Runs == nil {
		rec.Runs = map[string][]time.Time{}
	}
	if rec.Taken == nil {
		rec.Taken = map[string]time.Time{}
	}
	now := a.now()
	if _, ok := rec.Taken[d.ID]; ok {
		return nil, nil, nil, ""
	}
	for id, at := range rec.Taken {
		if now.Sub(at) > 24*time.Hour {
			delete(rec.Taken, id)
		}
	}
	var recent []time.Time // the hour's, and any the clock went back past (counted: they ran)
	for _, t := range rec.Runs[act.Name] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) > 60 {
		recent = recent[len(recent)-60:]
	}
	if len(recent) >= act.PerHour {
		rec.Runs[act.Name] = recent
		return nil, nil, nil, fmt.Sprintf("it ran %d times in the last hour: its limit", len(recent))
	}
	rec.Runs[act.Name] = append(recent, now)
	rec.Taken[d.ID] = now
	if j.kept.Running == nil {
		j.kept.Running = map[string]time.Time{}
	}
	j.kept.Running["action:"+d.ID] = now.UTC() // told cut short if the agent stops before its end
	if err := write(a.Dir, JobsFile, &j.kept); err != nil {
		return nil, nil, nil, "the agent couldn't keep its record: " + err.Error()
	}
	return act, script, w, ""
}

// actionTaken says, before an action's checks of the computer now, whether its request was taken before ("" and stop:
// not told again) or its runs this hour are its limit (why, and stop); the record is kept by checkAction after.
func (a *Agent) actionTaken(d client.ActionDelivery, act *verify.Action) (string, bool) {
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	a.loadJobs(j)
	if j.broken != nil { // (refused after the checks)
		return "", false
	}
	if _, ok := j.kept.Actions.Taken[d.ID]; ok {
		return "", true
	}
	now, n := a.now(), 0
	for _, t := range j.kept.Actions.Runs[act.Name] {
		if now.Sub(t) < time.Hour {
			n++
		}
	}
	if n >= act.PerHour {
		return fmt.Sprintf("it ran %d times in the last hour: its limit", n), true
	}
	return "", false
}

// runAction runs an action checked (or sends a wake's packets): the server told, its output given as it comes, its
// end told.
func (a *Agent) runAction(ctx context.Context, d client.ActionDelivery, act *verify.Action, script []byte, w *wakeTo) {
	start := time.Now()
	tell := context.WithoutCancel(ctx)
	j := a.jobsState()
	j.mu.Lock()
	j.actionsRunning++ // the restart in the window waits for it (JobsRunning)
	j.mu.Unlock()
	defer func() { // ended (or never started): no longer cut short
		j := a.jobsState()
		j.mu.Lock()
		j.actionsRunning--
		delete(j.kept.Running, "action:"+d.ID)
		if j.broken == nil {
			if err := write(a.Dir, JobsFile, &j.kept); err != nil {
				a.Log.Warn("couldn't keep the jobs' record", "err", err)
			}
		}
		j.mu.Unlock()
	}()
	if err := a.Client.StartRunOf(ctx, client.Actions, d.ID); client.Status(err) == http.StatusConflict {
		a.Log.Warn("an action the server no longer has waiting: not run", "action", act.Name)
		return
	} else if err != nil {
		a.Log.Warn("couldn't tell the server an action starts; it runs", "action", act.Name, "err", err)
	}
	a.Log.Info("an action runs", "action", act.Name, "params", d.Params)
	out := newRunOutputOf(a, tell, client.Actions, d.ID, nil)
	if w != nil {
		code, err := a.wake(ctx, w, out.add)
		out.close()
		a.endAction(tell, d.ID, code, err, time.Since(start).Milliseconds())
		return
	}
	file := ""
	if act.RunAs == "system" && a.Dir != "" { // where it may leave a file: the agent's folder, its own
		file = filepath.Join(a.Dir, "action-files", "action-"+d.ID+".zip")
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			a.Log.Warn("no folder for an action's file", "err", err)
			file = ""
		}
		os.Remove(file)
	}
	code, err := a.Runner.Run(ctx, JobRun{ID: "action-" + d.ID, Script: script, RunAs: act.RunAs, Secrets: map[string]string{},
		Limit: time.Duration(act.Limit) * time.Second, Expires: time.Now().Add(time.Duration(act.Limit) * time.Second),
		Params: d.Params, File: file}, out.add)
	if file != "" {
		if said := a.giveFile(ctx, d.ID, file); said != "" { // not past the agent's stop: the run's end is told still
			out.add(said + "\n")
		}
		os.Remove(file)
	}
	out.close()
	a.endAction(tell, d.ID, code, err, time.Since(start).Milliseconds())
}

// endAction tells the server how an action's run ended: done with its exit code, or failed.
func (a *Agent) endAction(ctx context.Context, id string, code *int, err error, took int64) {
	switch {
	case code != nil:
		a.endRunOf(ctx, client.Actions, id, client.RunEnd{Status: "done", ExitCode: code, TookMs: took})
	case err != nil:
		a.endRunOf(ctx, client.Actions, id, client.RunEnd{Status: "failed", Reason: err.Error(), TookMs: took})
	default:
		a.endRunOf(ctx, client.Actions, id, client.RunEnd{Status: "failed", Reason: "it didn't end", TookMs: took})
	}
}

// giveFile gives the server the file a run left (none: ""), in parts while the run is still running, then its size
// and SHA-256; what became of it, for the run's output.
func (a *Agent) giveFile(ctx context.Context, id, file string) string {
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		return "wmanager: the file it left couldn't be read: " + err.Error()
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return "wmanager: the file it left isn't one to give"
	}
	mb := func(n int64) string { return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MB" }
	if fi.Size() > agentproto.MaxActionFile {
		return "wmanager: the file it left (" + mb(fi.Size()) + ") is more than the server takes (" + mb(agentproto.MaxActionFile) + "): not given"
	}
	h := sha256.New()
	buf := make([]byte, client.FilePart)
	var size int64
	for n := 0; ; n++ {
		k, err := io.ReadFull(f, buf)
		if k > 0 {
			h.Write(buf[:k])
			size += int64(k)
			if size > agentproto.MaxActionFile { // grown since
				return "wmanager: the file it left grew past what the server takes: not given"
			}
			if err := a.Client.PutFilePart(ctx, id, n, buf[:k]); err != nil {
				return "wmanager: the file it left couldn't be given to the server: " + err.Error()
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return "wmanager: the file it left couldn't be read: " + err.Error()
		}
	}
	if size == 0 {
		return "wmanager: the file it left is empty: not given"
	}
	if err := a.Client.EndFile(ctx, id, size, hex.EncodeToString(h.Sum(nil))); err != nil {
		return "wmanager: the file it left couldn't be given to the server: " + err.Error()
	}
	return "wmanager: the file it left (" + mb(size) + ") is given to the server: the company's administrators download it from the run"
}

// endRunOf tells the server how a run of the kind ended.
func (a *Agent) endRunOf(ctx context.Context, kind, id string, e client.RunEnd) {
	if err := a.Client.EndRunOf(ctx, kind, id, e); err != nil && client.Status(err) != http.StatusConflict {
		a.Log.Warn("couldn't tell the server how a run ended", "kind", kind, "id", id, "err", err)
	}
}
