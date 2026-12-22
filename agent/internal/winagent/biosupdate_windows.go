package winagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/lechup/wmanager/agent/internal/agent"
)

// The BIOS update's install at the restart (v1.4, part 33d-2): the payload's own Install-BiosUpdate.ps1, in the
// folder only the administrators write (as the restart's notice), run by the service as SYSTEM with the update
// fetched as data, in a job object (its time up, or the agent ending first, ends all it started); its exit code says
// what came of it (agent.FlashBIOS).

// BootID is Windows' count of its starts, its prefetcher's (agent.Agent.BootID).
func BootID() (uint32, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`, registry.QUERY_VALUE)
	if err != nil {
		return 0, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("BootId")
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

// BootedAt is when Windows last started: its time since then (sleep included) back from now.
func BootedAt() time.Time { return time.Now().Add(-windows.DurationSinceBoot()) }

// maxInstallOutput is how much of the install's output is kept.
const maxInstallOutput = 64 << 10

// BIOSInstaller is the agent's RunBIOSInstall for the agent's folder dir.
func BIOSInstaller(dir string) func(context.Context, agent.BIOSUpdate) (int, string, error) {
	return func(ctx context.Context, u agent.BIOSUpdate) (int, string, error) {
		script := filepath.Join(filepath.Dir(filepath.Dir(dir)), "Install-BiosUpdate.ps1")
		if _, err := os.Stat(script); err != nil {
			return -1, "", fmt.Errorf("the payload's install: %w", err)
		}
		data, err := json.Marshal(u)
		if err != nil {
			return -1, "", err
		}
		ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
		cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
			"-Data", base64.StdEncoding.EncodeToString(data))
		cmd.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		cmd.Dir = filepath.Dir(script)
		var out limited
		cmd.Stdout, cmd.Stderr = &out, &out
		cmd.WaitDelay = 10 * time.Second
		job, err := startInJob(cmd)
		if err != nil {
			return -1, "", err
		}
		defer windows.CloseHandle(job) // what it left running ends with it
		err = cmd.Wait()
		switch {
		case ctx.Err() != nil:
			return -1, out.String(), fmt.Errorf("not ended in %v: ended, all it started with it", agent.BIOSInstallWait)
		case cmd.ProcessState != nil:
			// Its exit code, also when a process it left held its output after it (exec.ErrWaitDelay)
			return cmd.ProcessState.ExitCode(), out.String(), nil
		}
		return -1, out.String(), err
	}
}

// limited keeps the last maxInstallOutput bytes written.
type limited struct{ b bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	l.b.Write(p)
	if over := l.b.Len() - maxInstallOutput; over > 0 {
		l.b.Next(over)
	}
	return len(p), nil
}

func (l *limited) String() string { return l.b.String() }
