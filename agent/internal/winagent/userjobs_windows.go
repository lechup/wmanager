package winagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/agent"
)

// A job run as the signed-in user (decided 2026-11-30): once, in the session of the person signed in at the computer
// (the console; on a computer without one, its only session signed in, e.g. a single RDP session). With nobody signed
// in it waits for a sign-in until the job expires. It is Windows PowerShell on the script, started with the person's
// token on their desktop: the script in a folder only they (with SYSTEM and the administrators) may read, its
// secrets in its environment (theirs to read, as a group script run as the user), its output read as a SYSTEM
// job's, its time limit from its start.

// errNoUser is no person signed in to run a job as.
var errNoUser = errors.New("no person is signed in")

// SignedIn says whether a person is signed in to run a job as (the agent waits for one before a job starts).
func (r *JobRunner) SignedIn() bool {
	t, err := signedIn()
	if err != nil {
		return false
	}
	t.Close()
	return true
}

func (r *JobRunner) runAsUser(ctx context.Context, j agent.JobRun, out func(string)) (*int, error) {
	// The agent waited for a person to sign in; one who signed out since leaves the job unrun
	token, err := signedIn()
	if errors.Is(err, errNoUser) {
		return nil, errors.New("the person signed out before it started: nobody to run it as")
	}
	if err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("the person's account: %w", err)
	}
	sid := user.User.Sid.String()

	// The script, in a folder of its own only the person (with SYSTEM and the administrators) may read
	base := filepath.Join(filepath.Dir(r.Dir), "agent-user-run")
	if err := makeDir(base, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"); err != nil {
		return nil, err
	}
	dir := filepath.Join(base, j.ID)
	os.RemoveAll(dir)
	if err := makeDir(dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;"+sid+")"); err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	script := filepath.Join(dir, "job.ps1")
	body := j.Script
	if !bytes.HasPrefix(body, []byte("\xef\xbb\xbf")) {
		body = append([]byte("\xef\xbb\xbf"), body...)
	}
	if err := os.WriteFile(script, body, 0o600); err != nil {
		return nil, err
	}

	// The person's environment, with the job's
	env, err := token.Environ(false)
	if err != nil {
		return nil, fmt.Errorf("the person's environment: %w", err)
	}
	env = slices.DeleteFunc(powerShellEnv(env), func(kv string) bool { // the person's own can't stand in for the job's
		return strings.HasPrefix(strings.ToUpper(kv), "WMANAGER_")
	})
	env = append(env, "WMANAGER_JOB="+j.ID, "WMANAGER_COMPUTER="+os.Getenv("COMPUTERNAME"))
	for name, v := range j.Secrets {
		env = append(env, "WMANAGER_SECRET_"+strings.ToUpper(name)+"="+v)
	}
	for name, v := range j.Params { // an action's, checked against its signed bounds
		env = append(env, "WMANAGER_PARAM_"+strings.ToUpper(name)+"="+v)
	}
	var block []uint16
	for _, kv := range env {
		block = append(block, utf16.Encode([]rune(kv))...)
		block = append(block, 0)
	}
	block = append(block, 0)

	// Its output: a pipe whose writing end only the script gets (a handle list: none of the agent's other handles)
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer pr.Close()
	wh := windows.Handle(pw.Fd())
	if err := windows.SetHandleInformation(wh, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		pw.Close()
		return nil, err
	}
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		pw.Close()
		return nil, err
	}
	defer attrs.Delete()
	handles := []windows.Handle{wh}
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles[0])); err != nil {
		pw.Close()
		return nil, err
	}
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := &windows.StartupInfoEx{
		StartupInfo: windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{})), Desktop: desktop,
			Flags: windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW, ShowWindow: windows.SW_HIDE,
			StdOutput: wh, StdErr: wh},
		ProcThreadAttributeList: attrs.List(),
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	cmdline, _ := windows.UTF16PtrFromString(`"` + ps + `" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "` + script + `"`)
	// Its working folder: one of its own the person may write to, made here (not their %TEMP%, which they set: a
	// path to another host would make the computer's account sign in there)
	work := filepath.Join(dir, "work")
	if err := makeDir(work, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;"+sid+")"); err != nil {
		return nil, err
	}
	cwd, _ := windows.UTF16PtrFromString(work)
	var pi windows.ProcessInformation
	err = windows.CreateProcessAsUser(token, nil, cmdline, nil, nil, true,
		windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT|windows.EXTENDED_STARTUPINFO_PRESENT,
		&block[0], cwd, &si.StartupInfo, &pi)
	pw.Close() // the script's end of it only
	if err != nil {
		return nil, fmt.Errorf("Windows PowerShell didn't start in the person's session: %w", err)
	}
	windows.CloseHandle(pi.Thread)
	waited := true // the process handle is closed once nothing waits on it
	out(fmt.Sprintf("(as %s)\n", userName(user)))
	read := readOutput(pr, j.Secrets, out)

	ctx, cancel := context.WithTimeout(ctx, j.Limit)
	defer cancel()
	ended := make(chan struct{})
	go func() {
		windows.WaitForSingleObject(pi.Process, windows.INFINITE)
		close(ended)
	}()
	select {
	case <-ended:
	case <-ctx.Done(): // its time limit, a stop, or the agent stopping: the script and what it started
		exec.Command(taskkill(), "/PID", strconv.Itoa(int(pi.ProcessId)), "/T", "/F").Run()
		select {
		case <-ended:
		case <-time.After(30 * time.Second):
			waited = false // the waiting goroutine closes it when the process ends
			go func() { <-ended; windows.CloseHandle(pi.Process) }()
		}
	}
	if waited {
		defer windows.CloseHandle(pi.Process)
	}
	drain(pr, read)
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return nil, fmt.Errorf("its time limit (%s) was up: ended", j.Limit)
	case context.Canceled:
		return nil, errors.New("the agent stopped while it ran: ended")
	}
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil {
		return nil, err
	}
	c := int(int32(code))
	return &c, nil
}

// signedIn is the token of the person signed in at the computer's console, or of the only session signed in when the
// console has none: errNoUser when there is none (or more than one, none at the console).
func signedIn() (windows.Token, error) {
	var t windows.Token
	if id := windows.WTSGetActiveConsoleSessionId(); id != 0xFFFFFFFF {
		if err := windows.WTSQueryUserToken(id, &t); err == nil {
			return t, nil
		}
	}
	var infos *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &infos, &n); err != nil {
		return 0, fmt.Errorf("the sessions: %w", err)
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(infos)))
	var found []windows.Token
	for _, s := range unsafe.Slice(infos, n) {
		if s.SessionID == 0 || s.State != windows.WTSActive {
			continue
		}
		var st windows.Token
		if windows.WTSQueryUserToken(s.SessionID, &st) == nil {
			found = append(found, st)
		}
	}
	if len(found) == 1 {
		return found[0], nil
	}
	for _, st := range found {
		st.Close()
	}
	return 0, errNoUser
}

// makeDir makes a folder with the security descriptor sddl (none there: one there is taken as it is, its contents
// inheriting from it).
func makeDir(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(p, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("the folder %s: %w", path, err)
	}
	return nil
}

func userName(u *windows.Tokenuser) string {
	account, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return u.User.Sid.String()
	}
	return domain + `\` + account
}
