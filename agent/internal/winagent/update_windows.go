package winagent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/internal/show"
)

// The agent's own update on Windows (stage 6c, docs/agent.md "Updates"). The new program is put in place of the
// running one (renamed aside: Windows lets a running program's file be renamed, not overwritten), a scheduled task
// is made that puts the old one back unless the new one has passed its check by then, and the service ends so that
// Windows starts it again (its recovery), the new program. The new one checks itself at its start; one that fails
// puts the old one back at once, one that doesn't start (or hangs) is put back by the task.

// The programs beside the agent's, in its folder under Program Files.
const (
	oldExe    = "wmanager-agent.old.exe"
	newExe    = "wmanager-agent.new.exe"
	failedExe = "wmanager-agent.failed.exe"
)

// rollbackTask is the scheduled task that puts the old program back.
const rollbackTask = `\wmanager\wmanager-agent-rollback`

// failUpdateCheck makes the new program fail its check: set only for the VM test's program that must be put back
// (-ldflags -X).
var failUpdateCheck string

func fileHash(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SelfHash is the running program's SHA-256.
func SelfHash() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return fileHash(exe)
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// SelfUpdate (agent.SelfUpdate): the program at path, checked by the agent, put in place of the running one, the old
// kept beside it, and the task that puts it back made for after the deadline. Undone when a step fails.
func SelfUpdate(path string, u *agent.Update) error {
	dir, err := InstallDir()
	if err != nil {
		return err
	}
	exe, old, next := filepath.Join(dir, ExeName), filepath.Join(dir, oldExe), filepath.Join(dir, newExe)
	os.Remove(old)
	os.Remove(next)
	if err := copyFile(path, next); err != nil {
		return err
	}
	if h, err := fileHash(next); err != nil || h != u.To {
		os.Remove(next)
		return fmt.Errorf("the new program isn't the one checked (%v)", err)
	}
	if err := os.Rename(exe, old); err != nil {
		os.Remove(next)
		return err
	}
	if err := os.Rename(next, exe); err != nil {
		os.Rename(old, exe)
		return err
	}
	if err := scheduleRollback(old, u.Deadline.Add(time.Minute)); err != nil {
		os.Rename(exe, next)
		os.Rename(old, exe)
		os.Remove(next)
		return fmt.Errorf("the task that would put the old program back: %w", err)
	}
	return nil
}

// scheduleRollback makes the task that runs the old program's update-check after at, as SYSTEM, at once after a
// start if the computer was off then.
func scheduleRollback(program string, at time.Time) error {
	xml := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>wmanager: puts the old agent back if the new one hasn't passed its check (docs/agent.md "Updates")</Description></RegistrationInfo>
  <Triggers><TimeTrigger><StartBoundary>` + at.Local().Format("2006-01-02T15:04:05") + `</StartBoundary><Enabled>true</Enabled></TimeTrigger><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><StartWhenAvailable>true</StartWhenAvailable><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT30M</ExecutionTimeLimit><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>` + program + `</Command><Arguments>update-check</Arguments></Exec></Actions>
</Task>`
	f, err := os.CreateTemp("", "wmanager-rollback-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	// schtasks reads the XML as UTF-16 (little-endian, with its BOM)
	b := []byte{0xff, 0xfe}
	for _, r := range xml {
		b = append(b, byte(r), byte(r>>8))
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	f.Close()
	out, err := exec.Command(schtasks(), "/Create", "/TN", rollbackTask, "/XML", f.Name(), "/F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func schtasks() string {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		sys = `C:\Windows\System32`
	}
	return filepath.Join(sys, "schtasks.exe")
}

// RemoveTasks removes the payload's scheduled tasks (\wmanager\, lib\Task.ps1), each stopped first while it runs,
// and their folder (none: nothing to do); RemoveProfiles the network profiles the payload made (lib\Profiles.ps1's
// records, by the payload's scripts lib when the agent trusts them: "" none run), WireGuard's tunnel services running
// a file of wmanager's folder root, and the payload's registry key (v1.3, 26c: before the folder is emptied). Through
// the built-in remove.ps1, each with a time limit: one that hangs (a service that doesn't stop) doesn't hold the
// rest of the uninstall past the task's.
func RemoveTasks() error {
	return runRemove(removeCommand("tasks", "", ""), 10*time.Minute, "removing wmanager's tasks")
}

func RemoveProfiles(root, lib string) error {
	return runRemove(removeCommand("profiles", root, lib), 15*time.Minute, "removing wmanager's network profiles")
}

func runRemove(command string, limit time.Duration, what string) error {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return fmt.Errorf("the system folder: %w", err)
	}
	u := utf16.Encode([]rune(command))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	ps := filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.Env = powerShellEnv(os.Environ())
	cmd.WaitDelay = 10 * time.Second // its output's pipes too, held by a program it started
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return fmt.Errorf("%s: not ended within %v: %s", what, limit, show.Clip(strings.TrimSpace(string(out)), 600))
	}
	if err != nil {
		return fmt.Errorf("%s: %w: %s", what, err, show.Clip(strings.TrimSpace(string(out)), 600))
	}
	return nil
}

// WaitPayload waits for a run of the payload to end (its lock free), up to the time given; whether it ended.
func WaitPayload(d time.Duration) bool {
	for end := time.Now().Add(d); PayloadRunning(); time.Sleep(2 * time.Second) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}

func removeRollback() {
	exec.Command(schtasks(), "/Delete", "/TN", rollbackTask, "/F").Run()
}

// putBack puts the old program back in place of the new one (renamed aside as failed).
func putBack() error {
	dir, err := InstallDir()
	if err != nil {
		return err
	}
	exe, old := filepath.Join(dir, ExeName), filepath.Join(dir, oldExe)
	if _, err := os.Stat(old); err != nil {
		return fmt.Errorf("no old program to put back: %w", err)
	}
	os.Remove(filepath.Join(dir, failedExe))
	if err := os.Rename(exe, filepath.Join(dir, failedExe)); err != nil {
		return err
	}
	return os.Rename(old, exe)
}

// tidyUpdate removes what an update that is over left: the old or failed program (when it no longer runs), its
// task.
func tidyUpdate() {
	removeRollback()
	if dir, err := InstallDir(); err == nil {
		os.Remove(filepath.Join(dir, oldExe))
		os.Remove(filepath.Join(dir, failedExe))
		os.Remove(filepath.Join(dir, newExe))
	}
}

// CheckUpdate is the new program's check at the service's start, the agent loaded: the state applied verified, and
// the payload reading it (when the payload is there). Passed, the update is over; failed, the old program is put
// back and true says the service ends (Windows starts it again, the old one).
func CheckUpdate(a *agent.Agent, log *slog.Logger) bool {
	u, err := agent.ReadUpdate(a.Dir)
	if err != nil || u == nil {
		return false
	}
	if u.State != agent.UpdateTrying {
		tidyUpdate()
		return false
	}
	switch {
	case a.SelfHash == u.From: // the old program runs: the task put it back, or the swap didn't take
		u.State, u.Why = agent.UpdateFailed, "the old program runs again"
		agent.WriteUpdate(a.Dir, u)
		tidyUpdate()
		return false
	case a.SelfHash != u.To:
		return false
	}
	why := checkNew(a)
	if why == "" {
		u.State = agent.UpdatePassed
		if err := agent.WriteUpdate(a.Dir, u); err != nil {
			log.Error("couldn't record that the new agent passed its check", "err", err)
			return false
		}
		tidyUpdate()
		log.Info("the new agent passed its check: the update is done", "version", u.Version)
		return false
	}
	log.Error("the new agent failed its check: the old one is put back", "version", u.Version, "why", why)
	if err := putBack(); err != nil {
		log.Error("couldn't put the old agent back; the task will try", "err", err)
		return true
	}
	u.State, u.Why = agent.UpdateFailed, why
	agent.WriteUpdate(a.Dir, u)
	removeRollback()
	return true
}

// checkNew is the new program's check: why it fails, or "".
func checkNew(a *agent.Agent) string {
	if failUpdateCheck == "1" {
		return "failing its check on purpose (a test's program)"
	}
	if _, err := os.Stat(filepath.Join(a.Managed, agent.StateFile)); err == nil {
		if _, err := agent.Verify(a.Dir, a.Managed); err != nil {
			return "it doesn't verify the state applied: " + err.Error()
		}
	}
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return ""
	}
	common := filepath.Join(pd, "wmanager", "lib", "Common.ps1")
	if _, err := os.Stat(common); err != nil {
		return "" // no payload here to read it
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	script := "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; . '" +
		strings.ReplaceAll(common, "'", "''") + "'; if (Test-Path -LiteralPath (Join-Path $script:WmManagedDir 'state.json')) { $null = Get-WmAgentView }"
	sys, _ := windows.GetSystemDirectory()
	cmd := exec.CommandContext(ctx, filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile",
		"-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = powerShellEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "the payload doesn't read the state through it: " + strings.TrimSpace(string(out))
	}
	return ""
}

// rollbackPoll is how often the task reads the update's record while it gives the new program its time again.
const rollbackPoll = 10 * time.Second

// UpdateCheck is `wmanager-agent update-check`, which the task runs from the old program after the deadline: an
// update that hasn't passed its check by then is undone, the old program put back and the service started again.
// Found past late (the computer off or asleep over the deadline: agent.RollbackStep), the service is started and the
// new program given agent.CheckWithin again, the record read meanwhile, before it is judged.
func UpdateCheck() error {
	dir, err := Folder()
	if err != nil {
		return err
	}
	u, err := agent.ReadUpdate(dir)
	if err != nil {
		return err
	}
	step := agent.RollbackStep(u, time.Now(), BootedAt(), false)
	switch step {
	case agent.RollbackNone:
		removeRollback()
		return nil
	case agent.RollbackLater:
		return nil // too early (a start of the computer): the time's trigger comes
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if step == agent.RollbackWait {
		// The service started (already running or starting: as it is), its record read until the new time is up
		s.Start()
		for range int(agent.CheckWithin / rollbackPoll) {
			time.Sleep(rollbackPoll)
			if v, err := agent.ReadUpdate(dir); err == nil {
				u = v
			}
			if agent.RollbackStep(u, time.Now(), BootedAt(), true) == agent.RollbackNone {
				removeRollback()
				return nil
			}
		}
		if agent.RollbackStep(u, time.Now(), BootedAt(), true) != agent.RollbackPutBack {
			return nil
		}
	}
	stop(s)
	if err := putBack(); err != nil {
		s.Start()
		return err
	}
	u.State, u.Why = agent.UpdateFailed, "the new agent didn't pass its check within "+agent.CheckWithin.String()
	if err := agent.WriteUpdate(dir, u); err != nil {
		return err
	}
	if err := s.Start(); err != nil {
		return err
	}
	removeRollback()
	return nil
}
