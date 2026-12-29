package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// The agent's own update (stage 6c, docs/agent.md "Updates"): the agent of the version the state names for this
// computer, fetched and checked as the payload's ZIP is (the state's release certificate, SHA256SUMS signed with its
// key, the file the state and SHA256SUMS name), then handed to the platform (SelfUpdate: on Windows the program
// replaced, a task that puts the old one back unless the new one passes its check within CheckWithin, and the
// service restarted). A version that failed is not tried again until the state names another.

// UpdateFile is the agent's record of its own update, in its folder.
const UpdateFile = "update.json"

// CheckWithin is how long a new agent has to pass its check on the computer: start, verify the state applied, and
// the payload reading it. Reaching the server is not part of it, so a server can't cause a rollback.
const CheckWithin = 10 * time.Minute

// AgentExe is the agent's program in a release.
const AgentExe = "wmanager-agent.exe"

// The states of an update.
const (
	UpdateTrying = "trying" // the new program is in place, its check to come
	UpdatePassed = "passed"
	UpdateFailed = "failed" // the old program put back; the version isn't tried again until the state names another
)

// Update is the record of the agent's update: from and to the programs' SHA-256, the version, when it began, its
// deadline, and its state.
type Update struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Version  string    `json:"version"`
	At       time.Time `json:"at"`
	Deadline time.Time `json:"deadline"`
	State    string    `json:"state"`
	Why      string    `json:"why,omitempty"`
}

// RollbackLate is how long past an update's deadline the task that puts the old program back finds it only when the
// computer was off or asleep over it (the task's time comes a minute after the deadline).
const RollbackLate = 3 * time.Minute

// Rollback is what the task that puts the old program back does with the record of the agent's update.
type Rollback int

const (
	RollbackNone    Rollback = iota // the update is over (passed, failed, none): the task goes
	RollbackLater                   // the deadline not reached (a start of the computer): the task's time comes
	RollbackWait                    // the computer off or asleep over the deadline: the new program given its time again
	RollbackPutBack                 // the new program didn't pass its check in its time: the old one put back
)

// RollbackStep is what the task does with the record u at now, the computer started at booted; waited says it gave
// the new program its time again already. The deadline is counted from the swap, and the new program starts only a
// minute after it (the service's restart): a computer shut down or asleep before it passed its check, back after the
// deadline, would have it put back, and its version never tried again, for a check it didn't have the time to run. So
// a deadline found past late (the computer started since the swap, or RollbackLate past it) gives it CheckWithin
// again, from then, before the old program is put back.
func RollbackStep(u *Update, now, booted time.Time, waited bool) Rollback {
	switch {
	case u == nil || u.State != UpdateTrying:
		return RollbackNone
	case now.Before(u.Deadline):
		return RollbackLater
	case !waited && (booted.After(u.At) || now.Sub(u.Deadline) > RollbackLate):
		return RollbackWait
	}
	return RollbackPutBack
}

// ReadUpdate reads the record of the agent's update (nil: none).
func ReadUpdate(dir string) (*Update, error) {
	var u Update
	if err := read(dir, UpdateFile, &u); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return &u, nil
}

// WriteUpdate writes the record of the agent's update.
func WriteUpdate(dir string, u *Update) error { return write(dir, UpdateFile, u) }

// prepareSelfUpdate fetches and checks the agent of the version the state held names for this computer, when it
// isn't this one, and hands it to SelfUpdate; true when the agent should end its run (the platform restarts it,
// the new program).
func (a *Agent) prepareSelfUpdate(ctx context.Context) bool {
	if a.SelfUpdate == nil || a.SelfHash == "" {
		return false
	}
	v := a.view.Load()
	if v == nil || v.state == nil {
		return false
	}
	ver := v.state.ViewOf(a.Identity.Computer).Version
	want := ver.Files[AgentExe]
	if want == "" || want == a.SelfHash {
		return false
	}
	if u, err := ReadUpdate(a.Dir); err != nil || u != nil && u.To == want && u.State != UpdatePassed {
		return false // one tried, failed (or under way): not again until the state names another
	}
	if !a.releaseAt.IsZero() && a.releaseFor == ver.Name+"/agent" && a.now().Before(a.releaseAt) {
		return false
	}
	if err := a.fetchReleaseFile(ctx, v.state, ver, AgentExe); err != nil {
		wait := releaseWait(err)
		if ctx.Err() == nil {
			a.Log.Warn("the version's agent couldn't be fetched or checked; trying again later", "version", ver.Name,
				"err", err, "in", wait.Round(time.Second))
		}
		a.releaseFor, a.releaseAt = ver.Name+"/agent", a.now().Add(wait)
		return false
	}
	now := a.now()
	u := &Update{From: a.SelfHash, To: want, Version: ver.Name, At: now.UTC(), Deadline: now.Add(CheckWithin).UTC(), State: UpdateTrying}
	if err := WriteUpdate(a.Dir, u); err != nil {
		a.Log.Error("couldn't record the agent's update; not updated", "err", err)
		return false
	}
	if err := a.SelfUpdate(filepath.Join(a.Dir, ReleasesFolder, ver.Name, AgentExe), u); err != nil {
		u.State, u.Why = UpdateFailed, err.Error()
		WriteUpdate(a.Dir, u)
		a.Log.Error("the agent couldn't be updated; the old one carries on", "version", ver.Name, "err", err)
		return false
	}
	a.Log.Info("the agent is updated; it starts again as the new one, which has to pass its check", "version", ver.Name,
		"within", CheckWithin)
	return true
}
