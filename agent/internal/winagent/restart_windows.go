package winagent

import (
	"fmt"
	"io"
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

// PayloadRunning says whether a run of the payload holds its lock now (the scheduled update, say).
func PayloadRunning() bool {
	runtime.LockOSThread() // a mutex is its thread's: taken and released on the same one
	defer runtime.UnlockOSThread()
	name, err := windows.UTF16PtrFromString(RunMutex)
	if err != nil {
		return false
	}
	h, err := windows.CreateMutex(nil, false, name)
	if h == 0 {
		return false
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
	// A folder left by another person's notice goes first: one that can't (a file of theirs still open) isn't used
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("the notice's folder from before: %w", err)
	}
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
	b, err := takeFile(filepath.Dir(n.noticeDir()), file, maxChoice)
	if err != nil {
		return "", false
	}
	c := strings.TrimSpace(strings.TrimPrefix(string(b), "\xef\xbb\xbf"))
	switch c {
	case agent.ChoiceNow, agent.Choice1h, agent.Choice4h, agent.ChoiceNext:
		return c, true
	}
	return "", false
}

// maxChoice is the most of the choice's file read: one of four words (what follows isn't a choice anyway).
const maxChoice = 64

// takeFile reads at most limit bytes of a file in a folder the person may change, and removes it. Only a plain file at
// its very place under base (a folder only SYSTEM and the administrators may change) is read: opened without
// following a link (a symbolic link to another host would make the computer's account sign in there), through no
// folder that is one (a junction to elsewhere: a file there read and removed as SYSTEM), and never read whole (a huge
// file would take the agent's memory, again at each start). What is at its place is removed by the handle checked,
// not by its path again (a link itself, not where it leads); what is elsewhere is left.
func takeFile(base, file string, limit int64) ([]byte, error) {
	rel, err := filepath.Rel(base, file)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return nil, fmt.Errorf("%s is not under %s", file, base)
	}
	p, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return nil, err
	}
	// Not shared for writing: one being written isn't read half-written, it is taken at the next look
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), file)
	defer f.Close()
	want, err := finalPathOf(base)
	if err != nil {
		return nil, err
	}
	got, err := finalPath(h)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(got, want+`\`+rel) {
		return nil, fmt.Errorf("%s leads elsewhere (%s): not taken", file, got)
	}
	defer func() { // taken once: removed when the handle closes
		del := byte(1)
		windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &del, 1)
	}()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return nil, fmt.Errorf("%s is not a plain file (attributes %#x): not read", file, info.FileAttributes)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// finalPathOf is where a folder really is, its links followed (\\?\C:\...).
func finalPathOf(dir string) (string, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", fmt.Errorf("%s: %w", dir, err)
	}
	defer windows.CloseHandle(h)
	return finalPath(h)
}

// finalPath is where a handle's file really is: its normalized path with the drive's letter (\\?\C:\...).
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0) // FILE_NAME_NORMALIZED, VOLUME_NAME_DOS
		if err != nil {
			return "", err
		}
		if n < uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n) // too small: n is what it needs
	}
}

// Alive says whether the notice started is still there (true when the agent didn't start it: one from before it
// started again).
func (n *Notice) Alive() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.process == 0 {
		return true
	}
	var code uint32
	return windows.GetExitCodeProcess(n.process, &code) == nil && code == 259 // STILL_ACTIVE
}

// End closes the notice: its process ended by its handle (no tree: nothing else's id taken by mistake).
func (n *Notice) End() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.process == 0 {
		return
	}
	var code uint32
	if windows.GetExitCodeProcess(n.process, &code) == nil && code == 259 { // STILL_ACTIVE
		windows.TerminateProcess(n.process, 1)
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
