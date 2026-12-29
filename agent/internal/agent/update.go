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
