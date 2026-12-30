package winagent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/lechup/wmanager/agent/internal/activity"
)

// The helper in an employee's session (wmanager-agent activity; docs/v1.5.md, "What a computer gathers"), started by
// the service with the session's token: every 5 seconds a sample of the session, one line of JSON on its standard
// output, until the service is gone (its pipe closed). It reads the session's last input and its foreground window's
// program; a window's title only of a browser's, given as its page's title by activity.PageOf.

var (
	user32                          = windows.NewLazySystemDLL("user32.dll")
	procGetLastInputInfo            = user32.NewProc("GetLastInputInfo")
	procGetWindowTextW              = user32.NewProc("GetWindowTextW")
	procGetWindowTextLengthW        = user32.NewProc("GetWindowTextLengthW")
	procGetTickCount                = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount")
	procSHGetPropertyStoreForWindow = windows.NewLazySystemDLL("shell32.dll").NewProc("SHGetPropertyStoreForWindow")
	procCoInitializeEx              = windows.NewLazySystemDLL("ole32.dll").NewProc("CoInitializeEx")
	procPropVariantClear            = windows.NewLazySystemDLL("ole32.dll").NewProc("PropVariantClear")
	iidPropertyStore                = windows.GUID{Data1: 0x886d8eeb, Data2: 0x8cf2, Data3: 0x4446,
		Data4: [8]byte{0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99}}
	fmtidAppUserModel = windows.GUID{Data1: 0x9F4C2855, Data2: 0x9F79, Data3: 0x4B39,
		Data4: [8]byte{0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3}}
)

// ActivityHelper runs the helper, writing to out, and gives its exit code.
func ActivityHelper(out io.Writer) int {
	runtime.LockOSThread()        // COM's apartment is the thread's
	procCoInitializeEx.Call(0, 2) // COINIT_APARTMENTTHREADED, for the windows' property stores
	h := &helper{names: map[string]string{}}
	tick := time.NewTicker(activity.Step)
	defer tick.Stop()
	for {
		h.refresh()
		if _, err := out.Write(append(h.sample().Line(), '\n')); err != nil {
			return 0 // the service is gone
		}
		<-tick.C
	}
}

type helper struct {
	names      map[string]string // the programs' names read
	read       time.Time         // the last refresh
	edgeState  time.Time         // the Local State file's time when its profiles were read
	edge       []string          // the account's Edge profiles' names
	chromePage bool              // Chrome's titles gathered: its Incognito turned off by the company's policy
}

// refresh reads, each minute, the account's Edge profiles (when their file changed) and Chrome's policy.
func (h *helper) refresh() {
	if time.Since(h.read) < time.Minute {
		return
	}
	h.read = time.Now()
	h.chromePage = chromeIncognitoOff()
	local, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		h.edge = nil
		return
	}
	path := filepath.Join(local, `Microsoft\Edge\User Data\Local State`)
	fi, err := os.Stat(path)
	if err != nil {
		h.edge, h.edgeState = nil, time.Time{}
		return
	}
	if fi.ModTime().Equal(h.edgeState) {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	b, err := io.ReadAll(io.LimitReader(f, activity.MaxLocalState+1))
	f.Close()
	if err == nil {
		h.edge, h.edgeState = activity.EdgeProfiles(b), fi.ModTime()
	}
}

// chromeIncognitoOff is Chrome's policy IncognitoModeAvailability 1, Incognito turned off, as the computer's (the
// company's) policy sets it: HKLM, which only the administrators write (decided 2026-12-24).
func chromeIncognitoOff() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Google\Chrome`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, typ, err := k.GetIntegerValue("IncognitoModeAvailability")
	return err == nil && typ == registry.DWORD && v == 1
}

// sample is the session's sample now.
func (h *helper) sample() activity.Sample {
	var s activity.Sample
	lii := struct{ size, time uint32 }{size: 8}
	if r, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&lii))); r != 0 {
		now, _, _ := procGetTickCount.Call()
		s.Idle = int64(uint32(now) - lii.time)
	} else {
		s.Idle = activity.ActiveIdle // not known: not active
	}
	w := windows.GetForegroundWindow()
	if w == 0 {
		s.Kind = activity.KindNone
		return s
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(w, &pid); err != nil || pid == 0 {
		s.Kind = activity.KindNone
		return s
	}
	path, err := imagePath(pid)
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		s.Kind = activity.KindElevated
		return s
	case err != nil:
		s.Kind = activity.KindNone
		return s
	}
	if strings.EqualFold(filepath.Base(path), "ApplicationFrameHost.exe") {
		if path = behindFrame(w, pid); path == "" {
			s.Kind = activity.KindStore
			return s
		}
	}
	s.Program, s.Name = path, h.name(path)
	if activity.IsBrowser(path) {
		p := activity.PageOf(activity.Window{Program: path, Title: windowText(w), AppID: appUserModelID(w)},
			h.chromePage, h.edge)
		s.Title, s.App = p.Title, p.App
	}
	return s
}

// name is a program's name from its file's version information: its description, else its product's name.
func (h *helper) name(path string) string {
	if n, ok := h.names[path]; ok {
		return n
	}
	desc, product := versionStrings(path)
	n := desc
	if n == "" {
		n = product
	}
	if len(h.names) >= 1000 {
		clear(h.names)
	}
	h.names[path] = n
	return n
}

func imagePath(pid uint32) (string, error) {
	ph, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(ph)
	buf := make([]uint16, activity.MaxPath+1)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(ph, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// windowText is a window's title, whole (a cut one would lose a browser's suffix, and its page with it).
func windowText(w windows.HWND) string {
	n, _, _ := procGetWindowTextLengthW.Call(uintptr(w))
	if n == 0 || n > 4*activity.MaxLine {
		return ""
	}
	buf := make([]uint16, n+1)
	got, _, _ := procGetWindowTextW.Call(uintptr(w), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf[:got])
}

// appUserModelID is a window's AppUserModel ID from its property store (System.AppUserModel.ID); "" for none or
// not read.
func appUserModelID(w windows.HWND) string {
	var obj unsafe.Pointer // a COM object: its first word points at its methods
	if r, _, _ := procSHGetPropertyStoreForWindow.Call(uintptr(w), uintptr(unsafe.Pointer(&iidPropertyStore)),
		uintptr(unsafe.Pointer(&obj))); r != 0 || obj == nil {
		return ""
	}
	store := *(**[8]uintptr)(obj)
	defer syscall.SyscallN(store[2], uintptr(obj)) // Release
	key := struct {
		fmtid windows.GUID
		pid   uint32
	}{fmtidAppUserModel, 5}
	var pv [3]uint64 // PROPVARIANT: its type in the first 2 bytes, its value at 8
	if r, _, _ := syscall.SyscallN(store[5], uintptr(obj), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&pv))); r != 0 {
		return ""
	}
	defer procPropVariantClear.Call(uintptr(unsafe.Pointer(&pv)))
	if uint16(pv[0]) != 31 { // VT_LPWSTR
		return ""
	}
	return windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&pv[1])))
}

// behindFrame finds a Store program's own window in ApplicationFrameHost's frame: a child of another process. The
// callback is made once (a process may make only so many).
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

func behindFrame(w windows.HWND, framePID uint32) string {
	frame.pid, frame.found = framePID, ""
	windows.EnumChildWindows(w, frameCallback, nil)
	return frame.found
}

// versionStrings gives a program's file's description and product name, in its version information's first
// language.
func versionStrings(path string) (string, string) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 || size > 1<<20 {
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
		return windows.UTF16ToString(unsafe.Slice((*uint16)(p), l))
	}
	return strings.TrimSpace(get("FileDescription")), strings.TrimSpace(get("ProductName"))
}
