package winagent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/activity"
)

// Activity gathers the statistics of the computer's use (v1.5, requirement 44; docs/v1.5.md, "What a computer
// gathers"): a helper, wmanager-agent activity, in each session of an employee's account, started with the session's
// token, its samples summed per person and day (agent/internal/activity) and kept in a folder of the agent's own; and
// the sources besides (sources_windows.go). The service runs it while the agent runs (part 44e-3), Gathering telling
// it whether gathering is on (its helpers started only then; its sources' periods closed and Windows' settings set
// back once it isn't), CueSources when gathering turns on or off; cancelling Run stops neither.
type Activity struct {
	Dir    string // where the days are kept: a folder under ProgramData, SYSTEM's and the administrators' only
	Helper string // the program the helper runs: the agent's own, in its folder under Program Files
	Log    *slog.Logger
	// Gathering tells whether gathering is on at a time, as the state says (part 44e); nil: off
	Gathering    func(time.Time) bool
	SourcesEvery time.Duration // how often the sources are read; 0: SourcesEvery

	g     *activity.Gatherer
	ss    *activity.Sessions
	store activity.Store
	src   activity.Sources
	// the sources' read's accounts, and how many reads in a row each one's lookup failed
	people      map[string]person
	lookupFails map[string]int
	failed      map[string]bool // the accounts not told at this read
	powerAt     time.Time       // the battery report's last read
	powerFails  int             // the battery report's reads failed in a row
	powerAfter  int             // and those after a period's end
	networkBusy bool            // SRUM's network being read (startNetwork)
	networkDone chan srumRead   // its read, counted in the loop
	ctx         context.Context // Run's
	today       string
	kick        chan struct{}
	helpersOn   bool // the helpers started: gathering on at the last look
	mu          sync.Mutex
	procs       map[uint64]helperProc // the helpers running, by their start's Gen
	wg          sync.WaitGroup
}

// helperProc is a helper running: its process, and its pipe's end the service reads.
type helperProc struct {
	proc windows.Handle
	out  *os.File
}

// sessionCues are Windows' notices of the sessions (a sign-in or out, a lock, a connection): a cue to read the
// sessions again, never the notice's own data, which Go's svc package may have let go by then (trial 53).
var sessionCues = make(chan struct{}, 1)

// sourceCues are gathering turned on or off (part 44e-3): read at once, not at the next read.
var sourceCues = make(chan struct{}, 1)

// CueSources tells the gathering's sources that gathering turned on or off.
func CueSources() {
	select {
	case sourceCues <- struct{}{}:
	default:
	}
}

// CueSessions passes a notice of the sessions on to the gathering (the service's handler, at each one).
func CueSessions() {
	select {
	case sessionCues <- struct{}{}:
	default:
	}
}

// ActivityDir is the folder of the statistics' days and their sources' state, in the agent's folder dir (only SYSTEM
// and the administrators read it): the gathering's (Activity.Dir, part 44e) and the agent's, giving its days.
func ActivityDir(dir string) string { return filepath.Join(dir, "activity") }

// Run gathers until ctx ends: the days kept taken back, the sessions read at each notice and every
// activity.LookEvery, the days changed kept every minute, those older than the days kept forgotten each day. At its
// end the helpers are ended and the days kept.
func (a *Activity) Run(ctx context.Context) error {
	if err := EnsureFolder(a.Dir); err != nil {
		return err
	}
	if err := CheckFolder(a.Dir); err != nil {
		return err
	}
	a.store = activity.Store{Dir: a.Dir}
	a.ctx, a.networkDone = ctx, make(chan srumRead, 1)
	os.RemoveAll(filepath.Join(a.Dir, "srum")) // SRUM's copy of a read the service ended in
	a.g = activity.NewGatherer(time.Local)
	a.g.OnNotGathered = func(employee string, at time.Time, passed time.Duration) {
		a.Log.Info("the activity: a stretch not gathered", "employee", employee, "to", at.Format(time.TimeOnly),
			"passed", passed.Round(time.Millisecond))
	}
	a.ss = activity.NewSessions(a.g)
	a.kick = make(chan struct{}, 1)
	a.procs = map[uint64]helperProc{}
	a.daily()
	dates, err := a.store.Dates()
	if err != nil {
		a.Log.Warn("the activity kept: not read", "err", err)
	}
	for _, date := range dates {
		days, err := a.store.Load(date)
		if err != nil {
			a.Log.Warn("the activity kept: a day not read", "date", date, "err", err)
			continue
		}
		a.g.Restore(days)
	}
	if a.src, err = a.store.LoadSources(); err != nil {
		a.Log.Error("the activity: the sources' state not read, Windows' settings as found lost", "err", err)
	}
	noteOwnClears(a.src.Cleared...) // the print log's clears before, left out of the security events
	look := time.NewTicker(activity.LookEvery)
	defer look.Stop()
	save := time.NewTicker(time.Minute)
	defer save.Stop()
	every := a.SourcesEvery
	if every <= 0 {
		every = SourcesEvery
	}
	sources := time.NewTicker(every)
	defer sources.Stop()
	a.look()
	a.sources(time.Now())
	for {
		select {
		case <-ctx.Done():
			a.endAll()
			if a.save() { // the bookmark after the days' sums, as at each read
				a.saveSources()
			}
			return nil
		case <-look.C:
			a.look()
		case <-sessionCues:
			a.look()
		case <-a.kick:
			a.look()
		case <-save.C:
			a.save()
			a.daily()
		case <-sources.C:
			a.sources(time.Now())
		case <-sourceCues:
			a.sources(time.Now())
		case r := <-a.networkDone:
			a.countNetwork(r)
		}
	}
}

// daily forgets, once a day, the days older than those kept, and their files.
func (a *Activity) daily() {
	now := time.Now()
	today := now.Format(time.DateOnly)
	if today == a.today {
		return
	}
	a.today = today
	if err := a.store.Prune(today); err != nil {
		a.Log.Warn("the activity kept: old days not removed", "err", err)
	}
	a.g.Forget(now.AddDate(0, 0, -activity.KeepDays).Format(time.DateOnly))
}

// save keeps the days changed: false when one wasn't kept (kept at the next minute).
func (a *Activity) save() bool {
	all := true
	for _, date := range a.g.Dirty() {
		if err := a.store.Save(date, a.g.Days(date)); err != nil {
			a.Log.Warn("the activity: a day not kept", "date", date, "err", err)
			a.g.MarkDirty(date)
			all = false
		}
	}
	return all
}

// look reads the sessions and starts the helpers while gathering is on (Gathering); turned off, the helpers are ended
// and nothing of the sessions kept, so a session is counted from the look that turns it on again.
func (a *Activity) look() {
	now := time.Now()
	on := a.Gathering != nil && a.Gathering(now)
	if on != a.helpersOn {
		a.helpersOn = on
		a.Log.Info("the activity: the helpers", "on", on)
		CueSources() // the sources' periods turned at once with them
		if !on {
			a.endAll()
			a.ss = activity.NewSessions(a.g)
		}
	}
	if !on {
		return
	}
	list, err := readSessions()
	if err != nil {
		a.Log.Warn("the activity: the sessions not read", "err", err)
		return
	}
	starts := a.ss.Look(now, list)
	for _, st := range a.ss.Stalled(now) {
		a.Log.Warn("the activity: the helper gave no sample for a while: ended", "session", st.ID)
		a.end(st.Gen, 1)
	}
	for _, st := range starts {
		a.start(st)
	}
}

// end ends a helper, and closes its pipe's end: a pipe whose other end the helper handed to another process of its
// account would keep the reading on (closing it cancels the read).
func (a *Activity) end(gen uint64, code uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p, ok := a.procs[gen]; ok {
		windows.TerminateProcess(p.proc, code)
		p.out.Close()
	}
}

func (a *Activity) kickAfter(wait time.Duration) {
	if wait > 0 {
		time.AfterFunc(wait, func() {
			select {
			case a.kick <- struct{}{}:
			default:
			}
		})
	}
}

// endAll ends the helpers (the service stops; each would end at its next line anyway, its pipe closed) and waits for
// their ends to be read.
func (a *Activity) endAll() {
	a.mu.Lock()
	for _, p := range a.procs {
		windows.TerminateProcess(p.proc, 0)
		p.out.Close()
	}
	a.mu.Unlock()
	a.wg.Wait()
}

// start starts a helper in a session with its token, on its desktop, its standard output a pipe that only it gets.
func (a *Activity) start(st activity.Start) {
	began := time.Now()
	failed := func(err error) {
		wait := a.ss.Ended(st, 0, time.Now())
		a.Log.Warn("the activity: the helper didn't start", "session", st.ID, "err", err, "again in", wait.String())
		a.kickAfter(wait)
	}
	var token windows.Token
	if err := windows.WTSQueryUserToken(st.ID, &token); err != nil {
		failed(fmt.Errorf("the session's token: %w", err))
		return
	}
	defer token.Close()
	env, err := token.Environ(false)
	if err != nil {
		failed(fmt.Errorf("the account's environment: %w", err))
		return
	}
	var block []uint16
	for _, kv := range env {
		block = append(block, utf16.Encode([]rune(kv))...)
		block = append(block, 0)
	}
	block = append(block, 0)
	pr, pw, err := os.Pipe()
	if err != nil {
		failed(err)
		return
	}
	wh := windows.Handle(pw.Fd())
	if err := windows.SetHandleInformation(wh, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		pr.Close()
		pw.Close()
		failed(err)
		return
	}
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		pr.Close()
		pw.Close()
		failed(err)
		return
	}
	defer attrs.Delete()
	handles := []windows.Handle{wh}
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles[0])); err != nil {
		pr.Close()
		pw.Close()
		failed(err)
		return
	}
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := &windows.StartupInfoEx{
		StartupInfo: windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{})), Desktop: desktop,
			Flags: windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW, ShowWindow: windows.SW_HIDE,
			StdOutput: wh, StdErr: wh},
		ProcThreadAttributeList: attrs.List(),
	}
	cmdline, _ := windows.UTF16PtrFromString(`"` + a.Helper + `" activity`)
	cwd, _ := windows.UTF16PtrFromString(filepath.Dir(a.Helper))
	var pi windows.ProcessInformation
	err = windows.CreateProcessAsUser(token, nil, cmdline, nil, nil, true,
		windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT|windows.EXTENDED_STARTUPINFO_PRESENT|
			windows.BELOW_NORMAL_PRIORITY_CLASS, &block[0], cwd, &si.StartupInfo, &pi)
	pw.Close() // the helper's end of it only
	if err != nil {
		pr.Close()
		failed(err)
		return
	}
	windows.CloseHandle(pi.Thread)
	a.mu.Lock()
	a.procs[st.Gen] = helperProc{pi.Process, pr}
	a.mu.Unlock()
	a.Log.Info("the activity: a helper started", "session", st.ID, "pid", pi.ProcessId,
		"took", time.Since(began).Round(time.Millisecond))
	a.wg.Add(1)
	go a.read(st, pr, pi.Process)
}

// read takes a helper's lines until it ends, then tells its end; a line it may not give ends it.
func (a *Activity) read(st activity.Start, pr *os.File, proc windows.Handle) {
	defer a.wg.Done()
	r := bufio.NewReaderSize(pr, activity.MaxLine+2)
	for {
		line, err := r.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			err = fmt.Errorf("a line over %d bytes", activity.MaxLine)
		case err != nil: // the helper's end, or the service's (end, endAll)
		default:
			line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
			err = a.ss.Line(st, line, time.Now(), sessionLocked(st.ID))
		}
		if err == nil {
			continue
		}
		if !isPipeEnd(err) { // a line it may not give
			a.Log.Warn("the activity: the helper ended by the service", "session", st.ID, "err", err)
			a.end(st.Gen, 1)
		}
		break
	}
	pr.Close()
	var code uint32
	windows.WaitForSingleObject(proc, 10_000)
	if err := windows.GetExitCodeProcess(proc, &code); err != nil {
		code = 1
	}
	a.mu.Lock()
	delete(a.procs, st.Gen)
	a.mu.Unlock()
	windows.CloseHandle(proc)
	wait := a.ss.Ended(st, code, time.Now())
	a.Log.Info("the activity: a helper ended", "session", st.ID, "exit", fmt.Sprintf("%#x", code), "again in",
		wait.String())
	a.kickAfter(wait)
}

// isPipeEnd is a read's end at the pipe's: the helper ended, or the service closed its end.
func isPipeEnd(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, windows.ERROR_OPERATION_ABORTED) ||
		errors.Is(err, windows.ERROR_BROKEN_PIPE)
}

var procWTSQuerySessionInformationW = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")

// sessionInfo is a session's WTSSessionInfoEx (WTSINFOEX_LEVEL1_W): its state, its lock and its sign-in's time.
type sessionInfo struct {
	state  uint32
	locked bool // the lock flag "locked", or not known: no time counts active
	logon  int64
}

func querySession(id uint32) (sessionInfo, error) {
	var buf *byte
	var size uint32
	if r, _, err := procWTSQuerySessionInformationW.Call(0, uintptr(id), 25, // WTSSessionInfoEx
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&size))); r == 0 {
		return sessionInfo{}, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	if size < 176 {
		return sessionInfo{}, fmt.Errorf("WTSSessionInfoEx of %d bytes", size)
	}
	b := unsafe.Slice(buf, size)
	// Level (4), its padding, SessionId (4) at 8, SessionState at 12, SessionFlags at 16 (WTS_SESSIONSTATE_LOCK 0,
	// _UNLOCK 1, _UNKNOWN -1), the names to 164, LogonTime at 168
	return sessionInfo{state: binary.LittleEndian.Uint32(b[12:]), locked: binary.LittleEndian.Uint32(b[16:]) != 1,
		logon: int64(binary.LittleEndian.Uint64(b[168:]))}, nil
}

// sessionLocked is the session's lock as the service reads it: locked, or not known (nor read).
func sessionLocked(id uint32) bool {
	si, err := querySession(id)
	return err != nil || si.locked
}

// readSessions reads the sessions signed in: each one's account told an employee's or not.
func readSessions() ([]activity.Session, error) {
	var infos *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &infos, &n); err != nil {
		return nil, fmt.Errorf("the sessions: %w", err)
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(infos)))
	var list []activity.Session
	for _, s := range unsafe.Slice(infos, n) {
		if s.SessionID == 0 {
			continue
		}
		var token windows.Token
		if windows.WTSQueryUserToken(s.SessionID, &token) != nil {
			continue // nobody signed in
		}
		employee, err := employeeOf(token)
		profile, _ := token.GetUserProfileDirectory()
		token.Close()
		if err != nil || employee == "" {
			continue
		}
		si, err := querySession(s.SessionID)
		if err != nil {
			continue
		}
		list = append(list, activity.Session{ID: s.SessionID, Logon: si.logon, Active: s.State == windows.WTSActive,
			Locked: si.locked, Employee: employee, Profile: profile})
	}
	return list, nil
}

// employeeMark is an employee's account's description: the mark and the employee's id (lib\Employees.ps1,
// Test-WmEmployeeAccount).
var employeeMark = regexp.MustCompile(`^wmanager:e:([0-9a-f]{32})$`)

// userInfo24 is NetUserGetInfo's USER_INFO_24: whether the account is tied to an internet identity (a Microsoft
// account), and its SID.
type userInfo24 struct {
	InternetIdentity int32
	Flags            uint32
	ProviderName     *uint16
	PrincipalName    *uint16
	UserSid          *windows.SID
}

// employeeOf is the employee's id of the token's account when it is an employee's, as the payload tells one: a
// local account (not a Microsoft account's, nor a domain's) whose description is the mark; "" for any other.
func employeeOf(token windows.Token) (string, error) {
	u, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return employeeOfSID(u.User.Sid)
}

// employeeOfSID is employeeOf's, of an account's SID.
func employeeOfSID(sid *windows.SID) (string, error) {
	account, domain, use, err := sid.LookupAccount("")
	if err != nil {
		return "", err
	}
	computer, err := windows.ComputerName()
	if err != nil {
		return "", err
	}
	if use != windows.SidTypeUser || !strings.EqualFold(domain, computer) {
		return "", nil
	}
	name, err := windows.UTF16PtrFromString(account)
	if err != nil {
		return "", err
	}
	var buf *byte
	if err := windows.NetUserGetInfo(nil, name, 24, &buf); err != nil {
		return "", fmt.Errorf("the account %s: %w", account, err)
	}
	i24 := (*userInfo24)(unsafe.Pointer(buf))
	local := i24.InternetIdentity == 0 && i24.UserSid != nil && i24.UserSid.Equals(sid)
	windows.NetApiBufferFree(buf)
	if !local {
		return "", nil
	}
	if err := windows.NetUserGetInfo(nil, name, 10, &buf); err != nil {
		return "", fmt.Errorf("the account %s: %w", account, err)
	}
	defer windows.NetApiBufferFree(buf)
	m := employeeMark.FindStringSubmatch(windows.UTF16PtrToString((*windows.UserInfo10)(unsafe.Pointer(buf)).Comment))
	if m == nil {
		return "", nil
	}
	return m[1], nil
}
