package winagent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/agent"
)

// JobRunner runs the signed jobs on Windows (stage 5a): as SYSTEM, Windows PowerShell on the job's script, written to
// the agent's own folder (SYSTEM's and the administrators' only) for the run, and started in a working folder there
// too (jobs\work): the working folder is on Windows' search paths (a DLL loaded by name, a program a script starts
// by name through cmd.exe, a relative path), so not the system's temp folder, which users may write to on older
// Windows. Its secrets as WMANAGER_SECRET_<NAME> in its environment, as a group job's, never on its command line. Its
// output (standard and error, as they come) is read by lines in the OEM code page the console writes in. At its time
// limit the script and what it started are ended (taskkill /T, by its full path).
type JobRunner struct {
	Dir string // the agent's folder: the scripts go to its jobs folder for their runs
}

var (
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procGetOEMCP            = kernel32.NewProc("GetOEMCP")
	procWideCharToMultiByte = kernel32.NewProc("WideCharToMultiByte")
)

// runName is a run's id as it may name its files: a job's (hex) or an action's ("action-" and hex).
var runName = regexp.MustCompile(`^(action-)?[0-9a-f]{32}$`)

func (r *JobRunner) Run(ctx context.Context, j agent.JobRun, out func(string)) (*int, error) {
	if !runName.MatchString(j.ID) {
		return nil, errors.New("a run's id that isn't one: not run")
	}
	if j.RunAs == "user" {
		return r.runAsUser(ctx, j, out)
	}
	dir := filepath.Join(r.Dir, "jobs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	script := filepath.Join(dir, j.ID+".ps1")
	body := j.Script
	if !bytes.HasPrefix(body, []byte("\xef\xbb\xbf")) { // Windows PowerShell reads a script without its BOM as ANSI
		body = append([]byte("\xef\xbb\xbf"), body...)
	}
	if err := os.WriteFile(script, body, 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(script)

	work := filepath.Join(dir, "work") // inheriting the agent's folder's security
	if err := os.MkdirAll(work, 0o700); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, j.Limit)
	defer cancel()
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script)
	cmd.Dir = work
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	env := powerShellEnv(os.Environ())
	env = append(env, "WMANAGER_JOB="+j.ID, "WMANAGER_COMPUTER="+os.Getenv("COMPUTERNAME"))
	for name, v := range j.Secrets {
		env = append(env, "WMANAGER_SECRET_"+strings.ToUpper(name)+"="+v)
	}
	for name, v := range j.Params { // an action's, checked against its signed bounds
		env = append(env, "WMANAGER_PARAM_"+strings.ToUpper(name)+"="+v)
	}
	if j.File != "" { // where an action may leave a file for the server (the diagnostics bundle)
		env = append(env, "WMANAGER_ACTION_FILE="+j.File)
	}
	cmd.Env = env
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = pw, pw
	cmd.Cancel = func() error { // the script and what it started
		if cmd.Process == nil {
			return nil
		}
		return exec.Command(taskkill(), "/PID", strconv.Itoa(cmd.Process.Pid), "/T", "/F").Run()
	}
	cmd.WaitDelay = 30 * time.Second
	if err := cmd.Start(); err != nil {
		pr.Close()
		pw.Close()
		return nil, fmt.Errorf("Windows PowerShell didn't start: %w", err)
	}
	pw.Close()
	read := readOutput(pr, j.Secrets, out)
	werr := cmd.Wait()
	drain(pr, read)
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return nil, fmt.Errorf("its time limit (%s) was up: ended", j.Limit)
	case context.Canceled:
		return nil, errors.New("the agent stopped while it ran: ended")
	}
	var exit *exec.ExitError
	if werr != nil && !errors.As(werr, &exit) {
		return nil, werr
	}
	code := int(int32(uint32(cmd.ProcessState.ExitCode()))) // Windows' exit codes are 32 bits: exit -1 is -1
	return &code, nil
}

// taskkill is Windows' taskkill.exe by its full path, not looked for in the working folder and on PATH.
func taskkill() string {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		sys = `C:\Windows\System32`
	}
	return filepath.Join(sys, "taskkill.exe")
}

// readOutput reads a script's output from pr by lines (or parts of a long one), in the console's OEM code page, and
// gives it to out: a secret's value the code page can't write (with ? for its letters) masked as it comes out. The
// channel closes at the output's end.
func readOutput(pr *os.File, secrets map[string]string, out func(string)) <-chan struct{} {
	cp, _, _ := procGetOEMCP.Call()
	masked := map[string]string{}
	for name, v := range secrets {
		if w := encodeOEM(uint32(cp), v); w != v && strings.Trim(w, "?") != "" {
			masked[name] = w
		}
	}
	read := make(chan struct{})
	go func() {
		defer close(read)
		rd := bufio.NewReaderSize(pr, 64<<10)
		for {
			line, err := rd.ReadSlice('\n') // a line longer than the buffer comes in parts
			if len(line) > 0 {
				text := decodeOEM(uint32(cp), line)
				for _, w := range masked {
					text = strings.ReplaceAll(text, w, "***")
				}
				out(text)
			}
			if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
				return // the end of the output (or the pipe closed by drain)
			}
		}
	}()
	return read
}

// drain lets the output be read to its end once the script ended: a process it started that still holds the pipe
// gets a while, then the pipe is closed.
func drain(pr *os.File, read <-chan struct{}) {
	select {
	case <-read:
	case <-time.After(10 * time.Second):
		pr.Close()
		<-read
	}
	pr.Close()
}

// encodeOEM is s as it comes back from the code page cp: its letters the page can't write as ?.
func encodeOEM(cp uint32, s string) string {
	w, err := windows.UTF16FromString(s)
	if err != nil || len(w) <= 1 {
		return s
	}
	n, _, _ := procWideCharToMultiByte.Call(uintptr(cp), 0, uintptr(unsafe.Pointer(&w[0])), uintptr(len(w)-1), 0, 0, 0, 0)
	if n == 0 {
		return s
	}
	b := make([]byte, n)
	procWideCharToMultiByte.Call(uintptr(cp), 0, uintptr(unsafe.Pointer(&w[0])), uintptr(len(w)-1), uintptr(unsafe.Pointer(&b[0])), n, 0, 0)
	return decodeOEM(cp, b)
}

// decodeOEM is text in the code page cp (the console's OEM one) as a string.
func decodeOEM(cp uint32, b []byte) string {
	if len(b) == 0 {
		return ""
	}
	n, err := windows.MultiByteToWideChar(cp, 0, &b[0], int32(len(b)), nil, 0)
	if err != nil || n == 0 {
		return strings.ToValidUTF8(string(b), "?")
	}
	w := make([]uint16, n)
	if _, err := windows.MultiByteToWideChar(cp, 0, &b[0], int32(len(b)), &w[0], n); err != nil {
		return strings.ToValidUTF8(string(b), "?")
	}
	return string(utf16.Decode(w))
}
