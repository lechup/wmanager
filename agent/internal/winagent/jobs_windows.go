package winagent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/agent"
)

// JobRunner runs the signed jobs on Windows (stage 5a): as SYSTEM, Windows PowerShell on the job's script, written to
// the agent's own folder (SYSTEM's and the administrators' only) for the run; its secrets as WMANAGER_SECRET_<NAME>
// in its environment, as a group job's, never on its command line. Its output (standard and error, as they come) is
// read by lines in the OEM code page the console writes in. At its time limit the script and what it started are
// ended (taskkill /T).
type JobRunner struct {
	Dir string // the agent's folder: the scripts go to its jobs folder for their runs
}

var procGetOEMCP = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetOEMCP")

func (r *JobRunner) Run(ctx context.Context, j agent.JobRun, out func(string)) (*int, error) {
	if j.RunAs != "system" {
		return nil, errors.New("a job run as the signed-in user isn't run by this version of the agent yet")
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

	ctx, cancel := context.WithTimeout(ctx, j.Limit)
	defer cancel()
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script)
	cmd.Dir = os.TempDir()
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	env := os.Environ()
	env = append(env, "WMANAGER_JOB="+j.ID, "WMANAGER_COMPUTER="+os.Getenv("COMPUTERNAME"))
	for name, v := range j.Secrets {
		env = append(env, "WMANAGER_SECRET_"+strings.ToUpper(name)+"="+v)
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
		return exec.Command("taskkill.exe", "/PID", strconv.Itoa(cmd.Process.Pid), "/T", "/F").Run()
	}
	cmd.WaitDelay = 30 * time.Second
	if err := cmd.Start(); err != nil {
		pr.Close()
		pw.Close()
		return nil, fmt.Errorf("Windows PowerShell didn't start: %w", err)
	}
	pw.Close()
	cp, _, _ := procGetOEMCP.Call()
	read := make(chan struct{})
	go func() {
		defer close(read)
		sc := bufio.NewReader(pr)
		for {
			line, err := sc.ReadBytes('\n')
			if len(line) > 0 {
				out(decodeOEM(uint32(cp), line))
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					out("(the output couldn't be read further: " + err.Error() + ")\n")
				}
				return
			}
		}
	}()
	werr := cmd.Wait()
	pr.Close()
	<-read
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("its time limit (%s) was up: ended", j.Limit)
	}
	var exit *exec.ExitError
	if werr != nil && !errors.As(werr, &exit) {
		return nil, werr
	}
	code := cmd.ProcessState.ExitCode()
	return &code, nil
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
