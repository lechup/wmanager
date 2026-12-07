package winagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/internal/agentproto"
)

// LostSteps are the steps on a lost computer's system drive (agent.LostSteps): lost.ps1, built in, run by Windows
// PowerShell as SYSTEM.
type LostSteps struct{}

// lostStepFor is how long a step may take.
const lostStepFor = 2 * time.Minute

func runLost(ctx context.Context, call string) (string, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	u := utf16.Encode([]rune(lostCommand(call)))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	ctx, cancel := context.WithTimeout(ctx, lostStepFor)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile",
		"-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%v: %.500s", err, strings.TrimSpace(errOut.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func (LostSteps) Volume(ctx context.Context) (agent.LostVolume, error) {
	out, err := runLost(ctx, callVolume)
	if err != nil {
		return agent.LostVolume{}, err
	}
	return parseVolume([]byte(out))
}

func (LostSteps) Resume(ctx context.Context) error {
	_, err := runLost(ctx, callResume)
	return err
}

func (LostSteps) AddRecoveryPassword(ctx context.Context) (string, error) {
	out, err := runLost(ctx, callAdd)
	if err != nil {
		return "", err
	}
	id := agentproto.NormalProtector(out)
	if !agentproto.ValidProtector(id) {
		return "", fmt.Errorf("the new recovery password's id read as %.40q", out)
	}
	return id, nil
}

func (LostSteps) RemoveProtectors(ctx context.Context, keep []string) error {
	call, err := callRemove(keep)
	if err != nil {
		return err
	}
	_, err = runLost(ctx, call)
	return err
}

func (LostSteps) ForceRecovery(ctx context.Context, message string) error {
	_, err := runLost(ctx, callForceRecovery(message))
	return err
}

func (LostSteps) Restart(ctx context.Context) error {
	_, err := runLost(ctx, callRestart)
	return err
}

func (LostSteps) Shutdown(ctx context.Context) error {
	_, err := runLost(ctx, callShutdown)
	return err
}

func (LostSteps) Unlock(ctx context.Context) error {
	_, err := runLost(ctx, callUnlock)
	return err
}
