package winagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// rebootKeys are Windows' keys whose presence says a restart is needed.
var rebootKeys = []string{
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
	`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
}

// payloadKey is the payload's volatile key; its value Restart (1) is set for a restart of its own (a package's, a
// group script's, the computer's new name), not for files waiting to be replaced (PendingFileRenameOperations),
// which some programs ask for after each update: those get the user's notification only, no restart in the window.
const payloadKey = `SOFTWARE\wmanager\RebootRequired`

// RestartNeeded says whether the computer waits for a restart.
func RestartNeeded() bool {
	for _, k := range rebootKeys {
		if key, err := registry.OpenKey(registry.LOCAL_MACHINE, k, registry.QUERY_VALUE); err == nil {
			key.Close()
			return true
		}
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, payloadKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	v, _, err := key.GetIntegerValue("Restart")
	return err == nil && v == 1
}

// PayloadRunning says whether a run of the payload holds its lock now (the scheduled update, say). The lock opened,
// not made, with only the rights to wait for it and let it go: a run as SYSTEM makes it with SYSTEM's default
// security, which gives the administrators no more (an administrator's uninstall asks too). One that can't be opened
// for another reason counts as held.
func PayloadRunning() bool {
	runtime.LockOSThread() // a mutex is its thread's: taken and released on the same one
	defer runtime.UnlockOSThread()
	name, err := windows.UTF16PtrFromString(RunMutex)
	if err != nil {
		return false
	}
	h, err := windows.OpenMutex(windows.SYNCHRONIZE|windows.MUTEX_MODIFY_STATE, false, name)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false // no run made it
	}
	if err != nil {
		return true
	}
	defer windows.CloseHandle(h)
	switch ev, err := windows.WaitForSingleObject(h, 0); {
	case err != nil:
		return false
	case ev == windows.WAIT_OBJECT_0, ev == windows.WAIT_ABANDONED:
		windows.ReleaseMutex(h)
		return false
	}
	return true
}

// Notice starts and ends the restart's notice in the person's session, and reads their choice: the notice's exit code
// (10 restart now, 11 in 1 hour, 12 in 4 hours, 13 in the next window; Show-RestartNotice.ps1), read through the
// handle of the process the agent started. Nothing the person may write is read (no file of theirs a SYSTEM agent
// would open: a link, a huge file, one held open). The process is noted (its id and start, in the agent's folder),
// so the agent started again finds the notice under way.
type Notice struct {
	Dir     string // the agent's folder
	mu      sync.Mutex
	process windows.Handle // the notice's, while it runs
	taken   bool           // its choice taken: not again
}

// The notice's exit codes, by choice.
var noticeChoices = map[uint32]string{10: agent.ChoiceNow, 11: agent.Choice1h, 12: agent.Choice4h, 13: agent.ChoiceNext}

// noticeRecord is the notice under way, as noted in the agent's folder.
type noticeRecord struct {
	PID     uint32 `json:"pid"`
	Created int64  `json:"created"` // its start, as Windows' FILETIME: an id used again by another process isn't it
}

func (n *Notice) recordFile() string { return filepath.Join(n.Dir, "notice.json") }

// created is a process's start, as Windows gives it.
func created(h windows.Handle) (int64, error) {
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		return 0, err
	}
	return int64(c.HighDateTime)<<32 | int64(c.LowDateTime), nil
}

// found gives the process of the notice under way, the one noted when the agent started it before it started again
// (caller holds mu): ok false when none is noted; a process noted that is gone is no handle.
func (n *Notice) found() (ok bool) {
	if n.process != 0 {
		return true
	}
	b, err := os.ReadFile(n.recordFile())
	if err != nil {
		return false
	}
	var rec noticeRecord
	if json.Unmarshal(b, &rec) != nil || rec.PID == 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, rec.PID)
	if err != nil {
		return true // noted, gone: no handle (its choice, if any, is lost: the notice is shown again)
	}
	if c, err := created(h); err != nil || c != rec.Created {
		windows.CloseHandle(h)
		return true
	}
	n.process = h
	return true
}

// Show starts the notice: the payload's script in Windows PowerShell, with the person's token on their desktop.
func (n *Notice) Show(nt agent.Notice) error {
	n.End()
	token, err := signedIn()
	if err != nil {
		return err
	}
	defer token.Close()
	// The choice's folder of an agent before (the person could write it): gone, nothing is read from it
	os.RemoveAll(filepath.Join(filepath.Dir(n.Dir), "agent-user-run", "notice"))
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
		"-File", `"` + script + `"`, "-NextWindow", `"` + stamp(nt.NextWindow) + `"`}
	if !nt.RestartAt.IsZero() {
		args = append(args, "-RestartAt", stamp(nt.RestartAt))
	}
	if !nt.Deadline.IsZero() {
		args = append(args, "-Deadline", stamp(nt.Deadline))
	}
	for _, sw := range []struct {
		on   bool
		name string
	}{{nt.BIOS, "-Bios"}, {nt.Final, "-Final"}, {nt.Installing, "-Installing"}} {
		if sw.on {
			args = append(args, sw.name)
		}
	}
	cmdline, _ := windows.UTF16PtrFromString(strings.Join(args, " "))
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desktop,
		Flags: windows.STARTF_USESHOWWINDOW, ShowWindow: windows.SW_SHOWNORMAL}
	cwd, _ := windows.UTF16PtrFromString(filepath.Dir(script))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(token, nil, cmdline, nil, nil, false,
		windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT, &block[0], cwd, si, &pi); err != nil {
		return fmt.Errorf("the notice didn't start in the person's session: %w", err)
	}
	windows.CloseHandle(pi.Thread)
	rec := noticeRecord{PID: pi.ProcessId}
	rec.Created, _ = created(pi.Process)
	if b, err := json.Marshal(rec); err == nil {
		os.WriteFile(n.recordFile(), b, 0o600) // in the agent's folder: SYSTEM's and the administrators' only
	}
	n.mu.Lock()
	n.process, n.taken = pi.Process, false
	n.mu.Unlock()
	return nil
}

// Choice is the person's choice on the notice, taken once: its exit code, once it ended with one.
func (n *Notice) Choice() (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.found() || n.process == 0 || n.taken {
		return "", false
	}
	var code uint32
	if windows.GetExitCodeProcess(n.process, &code) != nil || code == 259 { // STILL_ACTIVE
		return "", false
	}
	c, ok := noticeChoices[code]
	n.taken = ok
	return c, ok
}

// Alive says whether the notice started is still there (true when none is known: one from an agent that noted none).
func (n *Notice) Alive() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.found() {
		return true
	}
	if n.process == 0 {
		return false // noted, gone
	}
	var code uint32
	return windows.GetExitCodeProcess(n.process, &code) == nil && code == 259 // STILL_ACTIVE
}

// End closes the notice: its process ended by its handle (no tree: nothing else's id taken by mistake).
func (n *Notice) End() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.found()
	os.Remove(n.recordFile())
	if n.process == 0 {
		return
	}
	var code uint32
	if windows.GetExitCodeProcess(n.process, &code) == nil && code == 259 { // STILL_ACTIVE
		windows.TerminateProcess(n.process, 1)
	}
	windows.CloseHandle(n.process)
	n.process, n.taken = 0, false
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

// SignedInPerson says whether a person is signed in: at the screen, or in a session disconnected (a remote one, a
// user switched away from), whose programs a restart would close too; when it can't be told, taken as yes (the
// notice then can't be shown, and the restart waits for the deadline rather than close someone's work unseen).
func SignedInPerson() bool {
	var infos *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &infos, &n); err != nil {
		return true
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(infos)))
	for _, s := range unsafe.Slice(infos, n) {
		if s.SessionID == 0 || s.State != windows.WTSActive && s.State != windows.WTSDisconnected {
			continue
		}
		var t windows.Token
		if windows.WTSQueryUserToken(s.SessionID, &t) == nil {
			t.Close()
			return true
		}
	}
	return false
}
