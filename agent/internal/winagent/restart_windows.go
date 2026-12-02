package winagent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/lechup/wmanager/agent/internal/agent"
)

// The restart in the maintenance window on Windows (v1.1, requirement 34): a restart is needed when Windows' servicing
// or Windows Update waits for one, or the payload flagged one (a package's, a group script's; its volatile key, gone
// at the restart); the notice is the payload's Show-RestartNotice.ps1, a window in the session of the person signed
// in (as a job run as the user is started), who answers in a folder only they (with SYSTEM and the administrators)
// may write to; the restart is shutdown.exe's.

// rebootKeys are the keys whose presence says a restart is needed.
var rebootKeys = []string{
	`SOFTWARE\wmanager\RebootRequired`,
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
	`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
}

// RestartNeeded says whether the computer waits for a restart.
func RestartNeeded() bool {
	for _, k := range rebootKeys {
		if key, err := registry.OpenKey(registry.LOCAL_MACHINE, k, registry.QUERY_VALUE); err == nil {
			key.Close()
			return true
		}
	}
	return false
}

// Notice starts and ends the restart's notice in the person's session, and reads their choice.
type Notice struct {
	Dir     string // the agent's folder
	mu      sync.Mutex
	process windows.Handle // the notice's, while it runs
	choice  string         // the choice file, for the notice under way
}

// noticeDir is the folder of the notice's choice: only the person (with SYSTEM and the administrators) may write it.
func (n *Notice) noticeDir() string {
	return filepath.Join(filepath.Dir(n.Dir), "agent-user-run", "notice")
}

// Show starts the notice: the payload's script in Windows PowerShell, with the person's token on their desktop.
func (n *Notice) Show(nt agent.Notice) error {
	n.End()
	token, err := signedIn()
	if err != nil {
		return err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("the person's account: %w", err)
	}
	sid := user.User.Sid.String()
	base := filepath.Join(filepath.Dir(n.Dir), "agent-user-run")
	if err := makeDir(base, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"); err != nil {
		return err
	}
	dir := n.noticeDir()
	os.RemoveAll(dir)
	if err := makeDir(dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;"+sid+")"); err != nil {
		return err
	}
	choice := filepath.Join(dir, "choice.txt")
	// The payload's own script, in the folder only the administrators write (not the copy's: no group's file)
	script := filepath.Join(filepath.Dir(filepath.Dir(n.Dir)), "Show-RestartNotice.ps1")
	if _, err := os.Stat(script); err != nil {
		return fmt.Errorf("the payload's notice: %w", err)
	}
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	env, err := token.Environ(false)
	if err != nil {
		return fmt.Errorf("the person's environment: %w", err)
	}
	var block []uint16
	for _, kv := range env {
		u, _ := windows.UTF16FromString(kv)
		block = append(block, u...)
	}
	block = append(block, 0)
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	args := []string{`"` + ps + `"`, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
		"-File", `"` + script + `"`, "-RestartAt", stamp(nt.RestartAt), "-NextWindow", `"` + stamp(nt.NextWindow) + `"`,
		"-ChoiceFile", `"` + choice + `"`}
	if !nt.Deadline.IsZero() {
		args = append(args, "-Deadline", stamp(nt.Deadline))
	}
	cmdline, _ := windows.UTF16PtrFromString(strings.Join(args, " "))
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desktop,
		Flags: windows.STARTF_USESHOWWINDOW, ShowWindow: windows.SW_SHOWNORMAL}
	cwd, _ := windows.UTF16PtrFromString(dir)
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(token, nil, cmdline, nil, nil, false,
		windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT, &block[0], cwd, si, &pi); err != nil {
		return fmt.Errorf("the notice didn't start in the person's session: %w", err)
	}
	windows.CloseHandle(pi.Thread)
	n.mu.Lock()
	n.process, n.choice = pi.Process, choice
	n.mu.Unlock()
	return nil
}

// Choice is the person's choice on the notice, taken once (the file removed).
func (n *Notice) Choice() (string, bool) {
	n.mu.Lock()
	file := n.choice
	n.mu.Unlock()
	if file == "" {
		file = filepath.Join(n.noticeDir(), "choice.txt") // a notice from before the agent started again
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", false
	}
	os.Remove(file)
	c := strings.TrimSpace(strings.TrimPrefix(string(b), "\xef\xbb\xbf"))
	switch c {
	case agent.ChoiceNow, agent.Choice1h, agent.Choice4h, agent.ChoiceNext:
		return c, true
	}
	return "", false
}

// End closes the notice (and what it started).
func (n *Notice) End() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.process == 0 {
		return
	}
	var pid uint32
	if id, err := windows.GetProcessId(n.process); err == nil {
		pid = id
	}
	var code uint32
	if windows.GetExitCodeProcess(n.process, &code) == nil && code == 259 && pid != 0 { // STILL_ACTIVE
		exec.Command("taskkill.exe", "/PID", strconv.Itoa(int(pid)), "/T", "/F").Run()
	}
	windows.CloseHandle(n.process)
	n.process, n.choice = 0, ""
}

// Restart restarts the computer at once, its programs closed (the person was told, or nobody is signed in).
func Restart(reason string) error {
	if len(reason) > 500 {
		reason = reason[:500]
	}
	out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), `System32\shutdown.exe`), "/r", "/f", "/t", "0",
		"/d", "p:2:17", "/c", reason).CombinedOutput()
	if err != nil {
		return fmt.Errorf("shutdown.exe: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// SignedInPerson says whether a person is signed in to tell.
func SignedInPerson() bool {
	t, err := signedIn()
	if err != nil {
		return false
	}
	t.Close()
	return true
}
