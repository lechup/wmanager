package winagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/firmware"
)

// firmwareWait is the longest a run of firmware.ps1 takes: Dell's catalog unpacked is 58 MB.
const firmwareWait = 5 * time.Minute

// ReadComputer reads what the makers' catalogs are matched with (v1.4, part 33a).
func ReadComputer(ctx context.Context) (firmware.Computer, error) {
	out, err := runFirmware(ctx, computerCommand())
	if err != nil {
		return firmware.Computer{}, err
	}
	return parseComputer(out)
}

// UnpackCabinet checks a maker's cabinet's Authenticode signature with Windows, its signer one of those named, and
// unpacks it into dir with expand.exe (v1.4, part 33a).
func UnpackCabinet(ctx context.Context, cabinet, dir string, signers []string) error {
	script, err := expandCommand(cabinet, dir, signers)
	if err != nil {
		return err
	}
	_, err = runFirmware(ctx, script)
	return err
}

// CheckSigned checks a maker's BIOS file's Authenticode signature with Windows, its signer one of those named (v1.4,
// part 33d-1).
func CheckSigned(ctx context.Context, file string, signers []string) error {
	script, err := signedCommand(file, signers)
	if err != nil {
		return err
	}
	_, err = runFirmware(ctx, script)
	return err
}

// unpackWait is the longest a maker's file takes to unpack its package.
const unpackWait = 10 * time.Minute

// RunUnpack runs a maker's file, checked, with the command line given after its name, in dir, to unpack it (a
// Lenovo's package, an HP's SoftPaq; v1.4, part 33d-1), and gives its exit code; an error when it didn't run or end,
// with what it wrote. Its temporary folder is one of its own in dir (SYSTEM's and the administrators' as dir, not
// Windows' shared one, where the extractors put their helper), and it runs in a job object that ends its processes
// (Inno Setup's setup.tmp) with it, or when its time is up.
func RunUnpack(ctx context.Context, dir, file, args string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, unpackWait)
	defer cancel()
	temp := filepath.Join(dir, "temp")
	if err := os.MkdirAll(temp, 0o700); err != nil {
		return -1, err
	}
	cmd := exec.CommandContext(ctx, file)
	// The command line built of the maker's switches (firmware.UnpackArgs), the program's path quoted first
	cmd.SysProcAttr = &windows.SysProcAttr{CmdLine: `"` + file + `" ` + args, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Dir = dir
	for _, e := range os.Environ() {
		if k, _, _ := strings.Cut(e, "="); !strings.EqualFold(k, "TMP") && !strings.EqualFold(k, "TEMP") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "TMP="+temp, "TEMP="+temp)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = 5 * time.Second
	job, err := startInJob(cmd)
	if err != nil {
		return -1, err
	}
	defer windows.CloseHandle(job) // the processes left end with it
	err = cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) && ctx.Err() == nil {
		return exit.ExitCode(), nil
	} else if err != nil {
		return -1, fmt.Errorf("%v: %.300s", err, strings.TrimSpace(out.String()))
	}
	return 0, nil
}

// startInJob starts cmd in a job object of its own, which ends whatever it started when it is closed (by the caller,
// after its Wait; with the agent, when it ends first) or cmd's context ends: its handle, for the caller to close.
func startInJob(cmd *exec.Cmd) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, fmt.Errorf("its job object: %w", err)
	}
	limit := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
		LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE}}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limit)), uint32(unsafe.Sizeof(limit))); err != nil {
		windows.CloseHandle(job)
		return 0, fmt.Errorf("its job object: %w", err)
	}
	cmd.Cancel = func() error {
		windows.TerminateJobObject(job, 1)
		return cmd.Process.Kill()
	}
	if err := cmd.Start(); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	// In the job at once, before it starts its own (Windows' child processes join their parent's job)
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, h)
		windows.CloseHandle(h)
	}
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		windows.CloseHandle(job)
		return 0, fmt.Errorf("its job object: %w", err)
	}
	return job, nil
}

// runFirmware runs a script of firmware.ps1's by Windows PowerShell: its output, or its error's message.
func runFirmware(ctx context.Context, script string) ([]byte, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, firmwareWait)
	defer cancel()
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := exec.CommandContext(ctx, filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile",
		"-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.Env = powerShellEnv(os.Environ())
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%v: %.300s", err, strings.TrimSpace(errOut.String()))
	}
	return out.Bytes(), nil
}
