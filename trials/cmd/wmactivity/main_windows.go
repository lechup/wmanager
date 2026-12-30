//go:build windows

// Command wmactivity runs trial S1 of v1.5 (docs/v1.5.md, its results in docs/trials.md) on a test virtual machine:
// a SYSTEM service that starts a helper in each signed-in session with the session's token, the helper reading the
// session's last input and its foreground window every 5 seconds. It is not part of wmanager: requirement 44's parts
// take over what the trial shows.
//
//	wmactivity install     install and start the service wmtrial-activity (as SYSTEM), its log in C:\ProgramData\wm-trial
//	wmactivity uninstall   stop and remove it
//	wmactivity sample      one sample of this session, printed (as the helper does)
//	wmactivity windows     this session's visible top-level windows: process, class, title, private-window flags,
//	                       AppUserModel ID (trial S2)
//	wmactivity srum <copy> <page size> <temp folder>   a copy of SRUM's database read through esent.dll (trial S4)
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	svcName = "wmtrial-activity"
	dir     = `C:\ProgramData\wm-trial`
)

var (
	user32                = windows.NewLazySystemDLL("user32.dll")
	procGetLastInputInfo  = user32.NewProc("GetLastInputInfo")
	procGetWindowTextW    = user32.NewProc("GetWindowTextW")
	procOpenInputDesktop  = user32.NewProc("OpenInputDesktop")
	procGetUserObjectInfo = user32.NewProc("GetUserObjectInformationW")
	procCloseDesktop      = user32.NewProc("CloseDesktop")
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCount      = kernel32.NewProc("GetTickCount")
	procK32GetProcMemInfo = kernel32.NewProc("K32GetProcessMemoryInfo")
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: wmactivity install | uninstall | sample | windows | srum <copy> <page size> <temp folder>")
	}
	switch os.Args[1] {
	case "install":
		install()
	case "uninstall":
		uninstall()
	case "service":
		check(svc.Run(svcName, &service{started: map[uint32]bool{}}))
	case "helper":
		helper()
	case "windows":
		listWindows()
	case "sample":
		b, _ := json.Marshal(sample())
		fmt.Println(string(b))
	default:
		fail("unknown command " + os.Args[1])
	}
}

func install() {
	exe, err := os.Executable()
	check(err)
	m, err := mgr.Connect()
	check(err)
	defer m.Disconnect()
	s, err := m.CreateService(svcName, exe, mgr.Config{StartType: mgr.StartAutomatic, DisplayName: "wmanager trial S1"},
		"service")
	check(err)
	defer s.Close()
	check(s.Start())
	fmt.Println("installed and started")
}

func uninstall() {
	m, err := mgr.Connect()
	check(err)
	defer m.Disconnect()
	s, err := m.OpenService(svcName)
	check(err)
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	time.Sleep(2 * time.Second)
	check(s.Delete())
	fmt.Println("removed")
}

// service: the SYSTEM side.
type service struct {
	mu      sync.Mutex
	started map[uint32]bool
	log     *os.File
}

func (s *service) logf(format string, a ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintf(s.log, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
}

var sessionEvents = map[uint32]string{1: "console-connect", 2: "console-disconnect", 3: "remote-connect",
	4: "remote-disconnect", 5: "logon", 6: "logoff", 7: "lock", 8: "unlock", 9: "remote-control", 10: "create",
	11: "terminate"}

func (s *service) Execute(_ []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	f, err := os.OpenFile(filepath.Join(dir, "s1-service.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return true, 1
	}
	s.log = f
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	s.logf("service running")
	s.sessions()
	s.scan()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s.logf("service stopping")
				st <- svc.Status{State: svc.StopPending}
				return false, 0
			case svc.SessionChange:
				var id uint32
				if c.EventData != 0 {
					id = (*(**windows.WTSSESSION_NOTIFICATION)(unsafe.Pointer(&c.EventData))).SessionID
				}
				name := sessionEvents[c.EventType]
				if name == "" {
					name = fmt.Sprint(c.EventType)
				}
				// x/sys/windows/svc's handler returns before this runs, so the notice's data may be gone: the id is
				// logged to see it, and the sessions are read again on their own
				s.logf("session-change %s session %d (from the notice's data)", name, id)
				s.sessions()
				s.scan()
			}
		case <-tick.C:
			s.scan()
		}
	}
}

var procWTSQuerySessionInformationW = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")

// sessions logs each session's state, lock flag and last input as WTSSessionInfoEx gives them.
func (s *service) sessions() {
	var infos *windows.WTS_SESSION_INFO
	var n uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &infos, &n) != nil {
		return
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(infos)))
	for _, si := range unsafe.Slice(infos, n) {
		var buf *byte
		var size uint32
		if r, _, err := procWTSQuerySessionInformationW.Call(0, uintptr(si.SessionID), 25, // WTSSessionInfoEx
			uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&size))); r == 0 {
			s.logf("  session %d: %v", si.SessionID, err)
			continue
		}
		b := unsafe.Slice(buf, size)
		flags := int32(binary.LittleEndian.Uint32(b[16:]))
		user := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&b[86])), 21))
		last := int64(binary.LittleEndian.Uint64(b[192:]))
		now := int64(binary.LittleEndian.Uint64(b[200:]))
		lock := map[int32]string{0: "locked", 1: "unlocked", -1: "unknown"}[flags]
		idle := "no last input"
		if last != 0 {
			idle = fmt.Sprintf("idle %d s", (now-last)/10000000)
		}
		s.logf("  session %d state %d user %q %s, %s", si.SessionID, si.State, user, lock, idle)
		windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	}
}

// scan starts a helper in each active session that has a signed-in user and none running.
func (s *service) scan() {
	var infos *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &infos, &n); err != nil {
		s.logf("enumerate: %v", err)
		return
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(infos)))
	for _, si := range unsafe.Slice(infos, n) {
		if si.SessionID == 0 || si.State != windows.WTSActive {
			continue
		}
		s.mu.Lock()
		running := s.started[si.SessionID]
		s.mu.Unlock()
		if running {
			continue
		}
		var t windows.Token
		if err := windows.WTSQueryUserToken(si.SessionID, &t); err != nil {
			continue
		}
		s.start(si.SessionID, t, windows.UTF16PtrToString(si.WindowStationName))
		t.Close()
	}
}

func (s *service) start(id uint32, t windows.Token, station string) {
	u, err := t.GetTokenUser()
	who := "?"
	if err == nil {
		if a, d, _, err := u.User.Sid.LookupAccount(""); err == nil {
			who = d + `\` + a
		}
	}
	elevated := t.IsElevated()
	var rd, wr windows.Handle
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	if err := windows.CreatePipe(&rd, &wr, &sa, 0); err != nil {
		s.logf("pipe: %v", err)
		return
	}
	_ = windows.SetHandleInformation(rd, windows.HANDLE_FLAG_INHERIT, 0)
	exe, _ := os.Executable()
	cmd, _ := windows.UTF16PtrFromString(fmt.Sprintf(`"%s" helper %d`, exe, id))
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	var env *uint16
	flags := uint32(windows.CREATE_NO_WINDOW)
	if windows.CreateEnvironmentBlock(&env, t, false) == nil {
		defer windows.DestroyEnvironmentBlock(env)
		flags |= windows.CREATE_UNICODE_ENVIRONMENT
	}
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desk,
		Flags: windows.STARTF_USESTDHANDLES, StdOutput: wr, StdErr: wr}
	var pi windows.ProcessInformation
	err = windows.CreateProcessAsUser(t, nil, cmd, nil, nil, true, flags, env, nil, &si, &pi)
	windows.CloseHandle(wr)
	if err != nil {
		windows.CloseHandle(rd)
		s.logf("start in session %d (%s): %v", id, who, err)
		return
	}
	windows.CloseHandle(pi.Thread)
	s.mu.Lock()
	s.started[id] = true
	s.mu.Unlock()
	s.logf("helper started in session %d (%s, station %s, token elevated %v), pid %d", id, who, station, elevated,
		pi.ProcessId)
	go func() {
		f := os.NewFile(uintptr(rd), "helper")
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 64*1024)
		for sc.Scan() {
			s.logf("s%d %s", id, sc.Text())
		}
		f.Close()
		var code uint32
		windows.WaitForSingleObject(pi.Process, 5000)
		_ = windows.GetExitCodeProcess(pi.Process, &code)
		windows.CloseHandle(pi.Process)
		s.logf("helper in session %d ended, exit %d", id, code)
		s.mu.Lock()
		delete(s.started, id)
		s.mu.Unlock()
	}()
}

// helper: the session's side.
func helper() {
	out := bufio.NewWriter(os.Stdout)
	start := time.Now()
	for {
		smp := sample()
		var c, e, k, u windows.Filetime
		if windows.GetProcessTimes(windows.CurrentProcess(), &c, &e, &k, &u) == nil {
			smp.CPUms = (ft(k) + ft(u)) / 10000
		}
		smp.MemKB = memKB()
		smp.Uptime = int64(time.Since(start).Seconds())
		b, _ := json.Marshal(smp)
		out.Write(b)
		out.WriteString("\n")
		if out.Flush() != nil {
			return
		}
		time.Sleep(5 * time.Second)
	}
}

type Sample struct {
	IdleMs     uint32 `json:"idle_ms"`
	Desktop    string `json:"input_desktop"`
	Title      string `json:"title"`
	Class      string `json:"class"`
	PID        uint32 `json:"pid"`
	Path       string `json:"path,omitempty"`
	PathErr    string `json:"path_err,omitempty"`
	Desc       string `json:"desc,omitempty"`
	Product    string `json:"product,omitempty"`
	Behind     string `json:"behind,omitempty"`
	CmdFlags   string `json:"cmd_flags,omitempty"`
	CmdErr     string `json:"cmd_err,omitempty"`
	CPUms      int64  `json:"cpu_ms,omitempty"`
	MemKB      uint64 `json:"mem_kb,omitempty"`
	Uptime     int64  `json:"up_s,omitempty"`
	ForeExists bool   `json:"fore"`
}

func sample() Sample {
	var smp Sample
	lii := struct{ size, time uint32 }{size: 8}
	if r, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&lii))); r != 0 {
		now, _, _ := procGetTickCount.Call()
		smp.IdleMs = uint32(now) - lii.time
	}
	smp.Desktop = inputDesktop()
	h := windows.GetForegroundWindow()
	if h == 0 {
		return smp
	}
	smp.ForeExists = true
	buf := make([]uint16, 512)
	n, _, _ := procGetWindowTextW.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	smp.Title = windows.UTF16ToString(buf[:n])
	if m, err := windows.GetClassName(h, &buf[0], int32(len(buf))); err == nil {
		smp.Class = windows.UTF16ToString(buf[:m])
	}
	_, _ = windows.GetWindowThreadProcessId(h, &smp.PID)
	smp.Path, smp.PathErr = imagePath(smp.PID)
	if strings.EqualFold(filepath.Base(smp.Path), "ApplicationFrameHost.exe") {
		smp.Behind = behindFrame(h, smp.PID)
	}
	p := smp.Path
	if smp.Behind != "" {
		p = smp.Behind
	}
	if p != "" {
		smp.Desc, smp.Product = versionStrings(p)
	}
	smp.CmdFlags, smp.CmdErr = cmdFlags(smp.PID)
	return smp
}

var (
	procEnumWindows     = user32.NewProc("EnumWindows")
	procIsWindowVisible = user32.NewProc("IsWindowVisible")
	procEnumPropsW      = user32.NewProc("EnumPropsW")
)

// listWindows prints each visible top-level window with a title: its process, class, title (its characters' code
// points where not plain ASCII, to see the separators), its process's private-window flags and its properties' names.
func listWindows() {
	cb := syscall.NewCallback(func(h windows.HWND, _ uintptr) uintptr {
		if v, _, _ := procIsWindowVisible.Call(uintptr(h)); v == 0 {
			return 1
		}
		buf := make([]uint16, 512)
		n, _, _ := procGetWindowTextW.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n == 0 {
			return 1
		}
		title := windows.UTF16ToString(buf[:n])
		var cls string
		if m, err := windows.GetClassName(h, &buf[0], int32(len(buf))); err == nil {
			cls = windows.UTF16ToString(buf[:m])
		}
		var pid uint32
		_, _ = windows.GetWindowThreadProcessId(h, &pid)
		path, perr := imagePath(pid)
		flags, _ := cmdFlags(pid)
		var odd []string
		for _, r := range title {
			if r > 0x7e {
				odd = append(odd, fmt.Sprintf("U+%04X", r))
			}
		}
		var props []string
		pcb := syscall.NewCallback(func(_ windows.HWND, name *uint16, _ windows.Handle) uintptr {
			if uintptr(unsafe.Pointer(name)) > 0xffff {
				props = append(props, windows.UTF16PtrToString(name))
			} else {
				props = append(props, fmt.Sprintf("atom%d", uintptr(unsafe.Pointer(name))))
			}
			return 1
		})
		procEnumPropsW.Call(uintptr(h), pcb)
		fmt.Printf("pid %d %s%s | class %s | title %q | non-ASCII %v | flags %q | aumid %q | relaunch name %q\n", pid,
			filepath.Base(path), perr, cls, title, odd, flags, appModel(h, 5), appModel(h, 4))
		_ = props
		return 1
	})
	procEnumWindows.Call(cb, 0)
}

var (
	procSHGetPropertyStoreForWindow = windows.NewLazySystemDLL("shell32.dll").NewProc("SHGetPropertyStoreForWindow")
	procCoInitializeEx              = windows.NewLazySystemDLL("ole32.dll").NewProc("CoInitializeEx")
	procPropVariantClear            = windows.NewLazySystemDLL("ole32.dll").NewProc("PropVariantClear")
	iidPropertyStore                = windows.GUID{Data1: 0x886d8eeb, Data2: 0x8cf2, Data3: 0x4446,
		Data4: [8]byte{0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99}}
	fmtidAppUserModel = windows.GUID{Data1: 0x9F4C2855, Data2: 0x9F79, Data3: 0x4B39,
		Data4: [8]byte{0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3}}
	coInit sync.Once
)

// appModel reads a window's System.AppUserModel property pid (5: its ID, 4: its relaunch display name) through the
// window's property store, as a string.
func appModel(h windows.HWND, pid uint32) string {
	coInit.Do(func() { procCoInitializeEx.Call(0, 2) }) // COINIT_APARTMENTTHREADED
	var obj unsafe.Pointer                              // a COM object: its first word points at its methods
	if r, _, _ := procSHGetPropertyStoreForWindow.Call(uintptr(h), uintptr(unsafe.Pointer(&iidPropertyStore)),
		uintptr(unsafe.Pointer(&obj))); r != 0 || obj == nil {
		return fmt.Sprintf("(no store %#x)", r)
	}
	store := *(**[8]uintptr)(obj)
	defer syscall.SyscallN(store[2], uintptr(obj)) // Release
	key := struct {
		fmtid windows.GUID
		pid   uint32
	}{fmtidAppUserModel, pid}
	var pv [3]uint64 // PROPVARIANT: vt in the first 2 bytes, the value at 8
	if r, _, _ := syscall.SyscallN(store[5], uintptr(obj), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&pv))); r != 0 {
		return fmt.Sprintf("(GetValue %#x)", r)
	}
	defer procPropVariantClear.Call(uintptr(unsafe.Pointer(&pv)))
	switch vt := uint16(pv[0]); vt {
	case 0:
		return ""
	case 31: // VT_LPWSTR
		return windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&pv[1])))
	default:
		return fmt.Sprintf("(vt %d)", vt)
	}
}

func inputDesktop() string {
	h, _, err := procOpenInputDesktop.Call(0, 0, 0x0001) // DESKTOP_READOBJECTS
	if h == 0 {
		return "none: " + err.Error()
	}
	defer procCloseDesktop.Call(h)
	buf := make([]uint16, 128)
	var need uint32
	procGetUserObjectInfo.Call(h, 2, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2), // UOI_NAME
		uintptr(unsafe.Pointer(&need)))
	return windows.UTF16ToString(buf)
}

func imagePath(pid uint32) (string, string) {
	ph, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err.Error()
	}
	defer windows.CloseHandle(ph)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(ph, 0, &buf[0], &n); err != nil {
		return "", err.Error()
	}
	return windows.UTF16ToString(buf[:n]), ""
}

// behindFrame finds a Store program's own window inside ApplicationFrameHost's frame: a child of another process.
// The callback is made once (Go allows a limited number of them in a process).
var (
	frame struct {
		pid   uint32
		found string
	}
	frameCallback = syscall.NewCallback(func(c windows.HWND, _ uintptr) uintptr {
		var pid uint32
		_, _ = windows.GetWindowThreadProcessId(c, &pid)
		if pid != 0 && pid != frame.pid {
			frame.found, _ = imagePath(pid)
			return 0
		}
		return 1
	})
)

func behindFrame(h windows.HWND, framePID uint32) string {
	frame.pid, frame.found = framePID, ""
	windows.EnumChildWindows(h, frameCallback, nil)
	return frame.found
}

func versionStrings(path string) (string, string) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return "", ""
	}
	data := make([]byte, size)
	if windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&data[0])) != nil {
		return "", ""
	}
	var tp unsafe.Pointer
	var tl uint32
	if windows.VerQueryValue(unsafe.Pointer(&data[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tp), &tl) != nil ||
		tl < 4 {
		return "", ""
	}
	lang := *(*[2]uint16)(tp)
	get := func(name string) string {
		var p unsafe.Pointer
		var l uint32
		sub := fmt.Sprintf(`\StringFileInfo\%04x%04x\%s`, lang[0], lang[1], name)
		if windows.VerQueryValue(unsafe.Pointer(&data[0]), sub, unsafe.Pointer(&p), &l) != nil || l == 0 {
			return ""
		}
		return windows.UTF16PtrToString((*uint16)(p))
	}
	return get("FileDescription"), get("ProductName")
}

// cmdFlags gives only the private-window flags a process's command line holds (never the line itself).
func cmdFlags(pid uint32) (string, string) {
	ph, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err.Error()
	}
	defer windows.CloseHandle(ph)
	buf := make([]byte, 64*1024)
	var ret uint32
	if err := windows.NtQueryInformationProcess(ph, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]),
		uint32(len(buf)), &ret); err != nil {
		return "", err.Error()
	}
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	line := strings.ToLower(us.String())
	var flags []string
	for _, f := range []string{"--incognito", "-inprivate", "--inprivate", "-private-window", "-private", "--app="} {
		if strings.Contains(line, f) {
			flags = append(flags, f)
		}
	}
	return strings.Join(flags, " "), ""
}

func memKB() uint64 {
	var pmc struct {
		cb                                       uint32
		pageFaults                               uint32
		peakWS, ws, qpPeak, qp, qnpPeak, qnp, pf uintptr
		peakPF                                   uintptr
	}
	pmc.cb = uint32(unsafe.Sizeof(pmc))
	if r, _, _ := procK32GetProcMemInfo.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&pmc)),
		uintptr(pmc.cb)); r == 0 {
		return 0
	}
	return uint64(pmc.ws) / 1024
}

func ft(f windows.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "wmactivity:", msg)
	os.Exit(1)
}
