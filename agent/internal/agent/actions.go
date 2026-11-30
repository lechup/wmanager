package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/verify"
)

// The actions approved in advance (stage 5b, docs/agent.md "Actions approved in advance"): the panel asks a computer
// to run one without a key, so the agent checks everything itself, against its verified state: the action is in it,
// for one of the computer's groups; the parameters fit their signed bounds; its runs on this computer in the last
// hour (kept in jobs.json) are fewer than its signed limit; each request runs once. Its script is the verified
// copy's (its hash the state's); it runs as a job does, its parameters as WMANAGER_PARAM_<NAME>.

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
		act, script, why := a.checkAction(d)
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
			select {
			case j.slots <- struct{}{}:
				defer func() { <-j.slots }()
			case <-ctx.Done():
				return
			}
			a.runAction(ctx, d, act, script)
		}()
	}
}

// checkAction checks a run of an action against the verified state and the record: the action and its script, or
// why it is refused ("" with none: taken before).
func (a *Agent) checkAction(d client.ActionDelivery) (*verify.Action, []byte, string) {
	v := a.view.Load()
	if v == nil || v.state == nil {
		return nil, nil, "no state held"
	}
	st := v.state
	act := st.Action(d.Action)
	if act == nil {
		return nil, nil, "the state held has no action " + d.Action
	}
	if !act.MayRun(st.ViewOf(a.Identity.Computer).Groups) {
		return nil, nil, "the action isn't for this computer's groups"
	}
	if err := act.CheckParams(d.Params); err != nil {
		return nil, nil, err.Error()
	}
	// Its script, as the verified copy has it: the state's hash
	if a.Managed == "" {
		return nil, nil, "no verified copy"
	}
	script, err := os.ReadFile(filepath.Join(a.Managed, FilesFolder, filepath.FromSlash(act.Script)))
	h := sha256.Sum256(script)
	if err != nil || hex.EncodeToString(h[:]) != st.Files[act.Script] {
		return nil, nil, "the verified copy doesn't have its script as the state held names it (not applied yet?)"
	}
	j := a.jobsState()
	j.mu.Lock()
	defer j.mu.Unlock()
	a.loadJobs(j)
	if j.broken != nil {
		return nil, nil, "the agent can't read its record (" + JobsFile + "): " + j.broken.Error()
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
		return nil, nil, ""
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
		return nil, nil, fmt.Sprintf("it ran %d times in the last hour: its limit", len(recent))
	}
	rec.Runs[act.Name] = append(recent, now)
	rec.Taken[d.ID] = now
	if j.kept.Running == nil {
		j.kept.Running = map[string]time.Time{}
	}
	j.kept.Running["action:"+d.ID] = now.UTC() // told cut short if the agent stops before its end
	if err := write(a.Dir, JobsFile, &j.kept); err != nil {
		return nil, nil, "the agent couldn't keep its record: " + err.Error()
	}
	return act, script, ""
}

// runAction runs an action checked: the server told, its output given as it comes, its end told.
func (a *Agent) runAction(ctx context.Context, d client.ActionDelivery, act *verify.Action, script []byte) {
	start := time.Now()
	tell := context.WithoutCancel(ctx)
	defer func() { // ended (or never started): no longer cut short
		j := a.jobsState()
		j.mu.Lock()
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
	code, err := a.Runner.Run(ctx, JobRun{ID: "action-" + d.ID, Script: script, RunAs: act.RunAs, Secrets: map[string]string{},
		Limit: time.Duration(act.Limit) * time.Second, Expires: time.Now().Add(time.Duration(act.Limit) * time.Second),
		Params: d.Params}, out.add)
	out.close()
	took := time.Since(start).Milliseconds()
	switch {
	case code != nil:
		a.endRunOf(tell, client.Actions, d.ID, client.RunEnd{Status: "done", ExitCode: code, TookMs: took})
	case err != nil:
		a.endRunOf(tell, client.Actions, d.ID, client.RunEnd{Status: "failed", Reason: err.Error(), TookMs: took})
	default:
		a.endRunOf(tell, client.Actions, d.ID, client.RunEnd{Status: "failed", Reason: "it didn't end", TookMs: took})
	}
}

// endRunOf tells the server how a run of the kind ended.
func (a *Agent) endRunOf(ctx context.Context, kind, id string, e client.RunEnd) {
	if err := a.Client.EndRunOf(ctx, kind, id, e); err != nil && client.Status(err) != http.StatusConflict {
		a.Log.Warn("couldn't tell the server how a run ended", "kind", kind, "id", id, "err", err)
	}
}
