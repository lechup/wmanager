package winagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/lechup/wmanager/agent/internal/agent"
)

// The BIOS update's install at the restart (v1.4, part 33d-2): the payload's own Install-BiosUpdate.ps1, in the
// folder only the administrators write (as the restart's notice), run by the service as SYSTEM with the update
// fetched as data, in a job object (its time up, or the agent ending first, ends all it started); its exit code says
// what came of it (agent.FlashBIOS).

// bootMarkKey is Windows' volatile mark of the BIOS update's install: made at it, gone at Windows' next start (a
// restart; a shutdown with Fast Startup keeps it, as it keeps a staged update waiting for a restart).
const bootMarkKey = `SOFTWARE\wmanager\BIOSUpdateBoot`

var procRegCreateKeyExW = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

// MarkBoot makes Windows' volatile mark (agent.Agent.MarkBoot).
func MarkBoot() error {
	parent, _, err := registry.CreateKey(registry.LOCAL_MACHINE, filepath.Dir(bootMarkKey), registry.CREATE_SUB_KEY)
	if err != nil {
		return err
	}
	defer parent.Close()
	name, err := windows.UTF16PtrFromString(filepath.Base(bootMarkKey))
	if err != nil {
		return err
	}
	const regOptionVolatile = 1
	var h windows.Handle
	var disposition uint32
	if r, _, _ := procRegCreateKeyExW.Call(uintptr(parent), uintptr(unsafe.Pointer(name)), 0, 0, regOptionVolatile,
		uintptr(windows.KEY_READ), 0, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disposition))); r != 0 {
		return fmt.Errorf("its volatile key: %w", windows.Errno(r))
	}
	return windows.RegCloseKey(h)
}

// BootMarked says whether Windows' volatile mark is there (agent.Agent.BootMarked).
func BootMarked() (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, bootMarkKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	k.Close()
	return true, nil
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
			return -1, "", fmt.Errorf("%w: the payload's script: %w", agent.ErrBIOSInstallNotRun, err)
		}
		data, err := json.Marshal(u)
		if err != nil {
			return -1, "", err
		}
		ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
		cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
			"-Data", base64.StdEncoding.EncodeToString(data))
		cmd.Env = powerShellEnv(os.Environ())
		cmd.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		cmd.Dir = filepath.Dir(script)
		var out limited
		cmd.Stdout, cmd.Stderr = &out, &out
		cmd.WaitDelay = 10 * time.Second
		job, err := startInJob(cmd)
		if err != nil {
			return -1, "", fmt.Errorf("%w: %w", agent.ErrBIOSInstallNotRun, err)
		}
		defer windows.CloseHandle(job) // what it left running at its time up ends with it
		err = cmd.Wait()
		exited := ctx.Err() == nil // the script ended in its time
		// What it started and didn't wait for (a maker's program of Windows' subsystem): waited for too, in its time
		for ctx.Err() == nil && jobActive(job) > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
		switch {
		case !exited:
			return -1, out.String(), fmt.Errorf("not ended in %v: ended, all it started with it", agent.BIOSInstallWait)
		case cmd.ProcessState != nil:
			// Its exit code, also when a process it left held its output after it (exec.ErrWaitDelay) or ran until its
			// time was up (ended with the job)
			o := out.String()
			if ctx.Err() != nil {
				o += fmt.Sprintf("\n(what it left running was ended at its %v)", agent.BIOSInstallWait)
			}
			return cmd.ProcessState.ExitCode(), o, nil
		}
		return -1, out.String(), err
	}
}

// jobActive is how many processes the job object has running (0 when it can't tell).
func jobActive(job windows.Handle) uint32 {
	var info struct { // JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
		TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime int64
		TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses     uint32
	}
	if err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil); err != nil {
		return 0
	}
	return info.ActiveProcesses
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
