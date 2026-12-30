package winagent

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The locks (the review of 2026-12-29): files in the agent's folder held open sharing nothing, made as its check wants
// them; one held is waited for, then busy; let go, it is taken by one waiting; none there is no holder; a named mutex
// of the old name, which any user could make first and hold, keeps nothing out.
func TestFileLock(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "wmanager", "state", "agent")
	if err := ensureUnder(base, dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, RunLockFile)
	busy := errors.New("busy")
	if lockHeld(path) {
		t.Fatal("none there, told held")
	}
	release, err := fileLock(path, 0, "the lock", busy)
	if err != nil {
		t.Fatal(err)
	}
	if !lockHeld(path) {
		t.Error("held, not told")
	}
	start := time.Now()
	if _, err := fileLock(path, 500*time.Millisecond, "the lock", busy); !errors.Is(err, busy) || time.Since(start) < 400*time.Millisecond {
		t.Errorf("taken twice: %v after %v", err, time.Since(start))
	}
	release()
	if lockHeld(path) {
		t.Error("let go, told held")
	}
	if err := CheckFolder(dir); err != nil { // the administrators', SYSTEM's and theirs only
		t.Errorf("the folder with its lock: %v", err)
	}
	// Waited for while another holds it, taken once they let it go
	release, err = fileLock(path, 0, "the lock", busy)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, release)
	again, err := fileLock(path, 10*time.Second, "the lock", busy)
	if err != nil {
		t.Fatalf("not taken once let go: %v", err)
	}
	again()

	// The old name's mutex, made and held by somebody else: nothing to the locks
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	name, _ := windows.UTF16PtrFromString(`Global\wmanager-run`)
	m, err := windows.CreateMutex(nil, true, name)
	if m == 0 {
		t.Fatalf("the mutex: %v", err)
	}
	defer windows.CloseHandle(m)
	defer windows.ReleaseMutex(m)
	if lockHeld(path) {
		t.Error("the mutex held, the lock told held")
	}
	if r, err := fileLock(path, time.Second, "the lock", busy); err != nil {
		t.Errorf("the mutex held, the lock not taken: %v", err)
	} else {
		r()
	}
}

// lockedBuffer keeps what a process writes, read while it runs.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The payload's lock taken by the payload (Enter-WmLock, the repository's lib\Common.ps1) and the agent, each keeping
// the other out; the file the payload makes as the agent's check of its folder wants it; its holder's end lets it go.
func TestRunLockWithPayload(t *testing.T) {
	common, err := filepath.Abs(filepath.Join("..", "..", "..", "lib", "Common.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	state := filepath.Join(base, "wmanager", "state")
	dir := filepath.Join(state, "agent")
	if err := ensureUnder(base, dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, RunLockFile)
	script := filepath.Join(t.TempDir(), "hold.ps1")
	if err := os.WriteFile(script, []byte(`param([string]$Common, [string]$State)
$ErrorActionPreference = 'Stop'
. $Common
$script:WmStateDir = $State
$lock = Enter-WmLock -WaitSeconds 1
if (-not $lock) { 'busy'; exit 3 }
'held'
$null = [Console]::In.ReadLine()
Exit-WmLock $lock
'let go'
`), 0o600); err != nil {
		t.Fatal(err)
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	type run struct {
		cmd    *exec.Cmd
		in     io.WriteCloser
		lines  chan string
		errs   *lockedBuffer
		waited chan struct{} // closed once the process ended and its output was read
	}
	start := func() *run {
		t.Helper()
		cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
			"-Common", common, "-State", state)
		cmd.Env = powerShellEnv(os.Environ()) // as the agent starts it: go test may run in PowerShell 7
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		errs := &lockedBuffer{}
		cmd.Stderr = errs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		r := &run{cmd: cmd, in: in, lines: make(chan string, 10), errs: errs, waited: make(chan struct{})}
		go func() {
			sc := bufio.NewScanner(out)
			for sc.Scan() {
				r.lines <- strings.TrimSpace(sc.Text())
			}
			close(r.lines)
			cmd.Wait()
			close(r.waited)
		}()
		t.Cleanup(func() { cmd.Process.Kill(); <-r.waited })
		return r
	}
	// ended is how the payload's process ended, and what it wrote on its standard error (a failure says why)
	ended := func(r *run) string {
		select {
		case <-r.waited:
		case <-time.After(10 * time.Second):
			r.cmd.Process.Kill()
			<-r.waited
		}
		code := -1
		if r.cmd.ProcessState != nil {
			code = r.cmd.ProcessState.ExitCode()
		}
		return "exit code " + strconv.Itoa(code) + ", its standard error:\n" + r.errs.String()
	}
	said := func(r *run, want string) {
		t.Helper()
		select {
		case line, ok := <-r.lines:
			if !ok {
				t.Fatalf("the payload ended without saying %q: %s", want, ended(r))
			}
			if line != want {
				t.Fatalf("the payload said %q, not %q: %s", line, want, ended(r))
			}
		case <-time.After(2 * time.Minute):
			t.Fatalf("the payload didn't say %q: %s", want, ended(r))
		}
	}

	// The payload holds it: the agent waits, then finds it busy; let go, the agent takes it
	p := start()
	said(p, "held")
	if !lockHeld(path) {
		t.Error("the payload holds it, not told")
	}
	if _, err := fileLock(path, 500*time.Millisecond, "the payload's lock", ErrRunning); !errors.Is(err, ErrRunning) {
		t.Errorf("taken while the payload holds it: %v", err)
	}
	if err := CheckFolder(dir); err != nil { // made by the payload: the administrators'
		t.Errorf("the folder with the payload's lock: %v", err)
	}
	p.in.Write([]byte("\r\n"))
	said(p, "let go")
	<-p.waited
	release, err := fileLock(path, 10*time.Second, "the payload's lock", ErrRunning)
	if err != nil {
		t.Fatalf("not taken once the payload let it go: %v", err)
	}
	// The agent holds it: the payload's run finds it busy
	q := start()
	said(q, "busy")
	if <-q.waited; q.cmd.ProcessState.ExitCode() != 3 {
		t.Errorf("the payload's run while the agent holds it: %s", ended(q))
	}
	release()
	// A run of the payload that ends without letting it go: its end lets it go
	k := start()
	said(k, "held")
	k.cmd.Process.Kill()
	<-k.waited
	release, err = fileLock(path, 10*time.Second, "the payload's lock", ErrRunning)
	if err != nil {
		t.Fatalf("not taken once the payload's run ended: %v", err)
	}
	release()
}

// The agent's folder removed at the uninstall (the review of 2026-12-29): once no lock in it is held (the payload's
// event scripts' and BIOS items' too, not only its runs'), so that a lock file held doesn't leave it half removed; a
// file held a moment after the wait is tried again.
func TestRemoveAgentFolder(t *testing.T) {
	defer func(n int, d time.Duration) { removeTries, removeRetry = n, d }(removeTries, removeRetry)
	removeTries, removeRetry = 10, 200*time.Millisecond
	newFolder := func() string {
		t.Helper()
		base := t.TempDir()
		dir := filepath.Join(base, "wmanager", "state", "agent")
		if err := ensureUnder(base, dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "identity.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	busy := errors.New("busy")

	// An event script holds its lock: waited for, then all of the folder removed
	dir := newFolder()
	if !WaitLocks(dir, 0) {
		t.Fatal("no lock held, told held")
	}
	for _, f := range []string{EventsLockFile, BIOSItemLockFile, RunLockFile} {
		release, err := fileLock(filepath.Join(dir, f), 0, f, busy)
		if err != nil {
			t.Fatal(err)
		}
		if WaitLocks(dir, 300*time.Millisecond) {
			t.Errorf("%s held, not waited for", f)
		}
		release()
	}
	release, err := fileLock(filepath.Join(dir, EventsLockFile), 0, "events", busy)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(time.Second, release)
	start := time.Now()
	if err := RemoveAgentFolder(dir, 30*time.Second); err != nil || time.Since(start) < 800*time.Millisecond {
		t.Fatalf("removed: %v after %v", err, time.Since(start))
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the folder left: %v", err)
	}

	// A file held past the wait for the locks, let go a moment after: the removal tried again
	dir = newFolder()
	other, err := fileLock(filepath.Join(dir, "other.tmp"), 0, "a file", busy)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(time.Second, other)
	if err := RemoveAgentFolder(dir, 0); err != nil {
		t.Fatalf("not removed once let go: %v", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the folder left: %v", err)
	}

	// A lock held for good: said so, the error naming it
	dir = newFolder()
	held, err := fileLock(filepath.Join(dir, BIOSItemLockFile), 0, "the BIOS items", busy)
	if err != nil {
		t.Fatal(err)
	}
	defer held()
	removeTries = 2
	if err := RemoveAgentFolder(dir, 300*time.Millisecond); err == nil || !strings.Contains(err.Error(), "still held") {
		t.Fatalf("a lock held for good: %v", err)
	}
}
