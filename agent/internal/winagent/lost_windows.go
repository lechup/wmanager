package winagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/internal/agentproto"
)

// LostSteps are the steps on a lost computer's system drive (agent.LostSteps): lost.ps1, built in, run by Windows
// PowerShell as SYSTEM from a file in the agent's folder (Dir: SYSTEM's only, checked at the start), written anew for
// each step: the script with its call is longer than a command line takes.
type LostSteps struct{ Dir string }

// lostStepFor is how long a step may take; lostStepFile is the step's script, in the agent's folder.
const (
	lostStepFor  = 2 * time.Minute
	lostStepFile = "lost-step.ps1"
)

func (l LostSteps) run(ctx context.Context, call string) (string, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	if l.Dir == "" {
		return "", errors.New("no agent's folder for the step's script")
	}
	file := filepath.Join(l.Dir, lostStepFile)
	// UTF-8 with its BOM, as Windows PowerShell 5.1 reads a script's letters right
	if err := os.WriteFile(file, append([]byte("\ufeff"), lostCommand(call)...), 0o600); err != nil {
		return "", fmt.Errorf("the step's script: %w", err)
	}
	defer os.Remove(file)
	ctx, cancel := context.WithTimeout(ctx, lostStepFor)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile",
		"-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%v: %.500s", err, strings.TrimSpace(errOut.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func (l LostSteps) Volume(ctx context.Context) (agent.LostVolume, error) {
	out, err := l.run(ctx, callVolume)
	if err != nil {
		return agent.LostVolume{}, err
	}
	return parseVolume([]byte(out))
}

func (l LostSteps) Resume(ctx context.Context) error {
	_, err := l.run(ctx, callResume)
	return err
}

func (l LostSteps) AddRecoveryPassword(ctx context.Context) (string, error) {
	out, err := l.run(ctx, callAdd)
	if err != nil {
		return "", err
	}
	id := agentproto.NormalProtector(out)
	if !agentproto.ValidProtector(id) {
		return "", fmt.Errorf("the new recovery password's id read as %.40q", out)
	}
	return id, nil
}

func (l LostSteps) RemoveProtectors(ctx context.Context, keep []string) error {
	call, err := callRemove(keep)
	if err != nil {
		return err
	}
	_, err = l.run(ctx, call)
	return err
}

func (l LostSteps) ForceRecovery(ctx context.Context, message string) error {
	_, err := l.run(ctx, callForceRecovery(message))
	return err
}

func (l LostSteps) Restart(ctx context.Context) error {
	_, err := l.run(ctx, callRestart)
	return err
}

func (l LostSteps) Shutdown(ctx context.Context) error {
	_, err := l.run(ctx, callShutdown)
	return err
}

func (l LostSteps) Unlock(ctx context.Context) error {
	_, err := l.run(ctx, callUnlock)
	return err
}

func (l LostSteps) ClearForWipe(ctx context.Context) error {
	_, err := l.run(ctx, callClear)
	return err
}

func (l LostSteps) EnableRecovery(ctx context.Context) error {
	_, err := l.run(ctx, callRecovery)
	return err
}

func (l LostSteps) Wipe(ctx context.Context) error {
	_, err := l.run(ctx, callWipe)
	return err
}

func (l LostSteps) LockNeverSent(ctx context.Context) error {
	_, err := l.run(ctx, callNever)
	return err
}
