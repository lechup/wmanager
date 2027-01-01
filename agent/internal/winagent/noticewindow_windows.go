package winagent

import (
	"encoding/json/v2"
	"io"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The helper's notice (v1.5, part 44e-3b; docs/agent.md, "The notice and the computer's 14 days"):
// wmanager-agent activity-notice, started by the service in an employee's session where the sign-in can't show the
// statistics' notice (the company's own legal notice there, or Windows signing in by itself), shows it in a window
// of its own, its title and text read as JSON from its standard input. The window's OK writes "ok" on its standard
// output and ends it. It has no other way to close, as the sign-in's notice has none; the service shows it in each
// employee's session until the first OK (decided 2027-01-01).

// MaxNoticeInput is the most the notice's window reads of its standard input: the state's notices in all their
// languages, with room to spare.
const MaxNoticeInput = 1 << 20

var (
	gdi32                     = windows.NewLazySystemDLL("gdi32.dll")
	procRegisterClassExW      = user32.NewProc("RegisterClassExW")
	procCreateWindowExW       = user32.NewProc("CreateWindowExW")
	procDefWindowProcW        = user32.NewProc("DefWindowProcW")
	procGetMessageW           = user32.NewProc("GetMessageW")
	procIsDialogMessageW      = user32.NewProc("IsDialogMessageW")
	procTranslateMessage      = user32.NewProc("TranslateMessage")
	procDispatchMessageW      = user32.NewProc("DispatchMessageW")
	procPostQuitMessage       = user32.NewProc("PostQuitMessage")
	procSendMessageW          = user32.NewProc("SendMessageW")
	procDestroyWindow         = user32.NewProc("DestroyWindow")
	procMoveWindow            = user32.NewProc("MoveWindow")
	procShowWindow            = user32.NewProc("ShowWindow")
	procSetForegroundWindow   = user32.NewProc("SetForegroundWindow")
	procSetFocus              = user32.NewProc("SetFocus")
	procGetFocus              = user32.NewProc("GetFocus")
	procGetSystemMetrics      = user32.NewProc("GetSystemMetrics")
	procGetClientRect         = user32.NewProc("GetClientRect")
	procSystemParametersInfoW = user32.NewProc("SystemParametersInfoW")
	procSetProcessDPIAware    = user32.NewProc("SetProcessDPIAware")
	procGetDpiForSystem       = user32.NewProc("GetDpiForSystem")
	procLoadCursorW           = user32.NewProc("LoadCursorW")
	procCreateFontIndirectW   = gdi32.NewProc("CreateFontIndirectW")
)

const (
	wsCaption          = 0x00C00000
	wsThickFrame       = 0x00040000
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsVScroll          = 0x00200000
	wsTabStop          = 0x00010000
	wsExTopmost        = 0x00000008
	wsExClientEdge     = 0x00000200
	wsExControlParent  = 0x00010000
	esMultiline        = 0x0004
	esAutoVScroll      = 0x0040
	esReadOnly         = 0x0800
	bsDefPushButton    = 0x0001
	wmDestroy          = 0x0002
	wmSize             = 0x0005
	wmClose            = 0x0010
	wmSetText          = 0x000C
	wmSetFont          = 0x0030
	wmCommand          = 0x0111
	wmKeyDown          = 0x0100
	vkTab              = 0x09
	vkReturn           = 0x0D
	emSetLimitText     = 0x00C5
	idOK               = 1
	swShowNormal       = 1
	smCXScreen         = 0
	smCYScreen         = 1
	spiNonClientMetric = 0x0029
	idcArrow           = 32512
	colorBtnFace       = 15
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
	Private uint32
}

type logFont struct {
	Height, Width, Escapement, Orientation, Weight int32
	Italic, Underline, StrikeOut, CharSet          byte
	OutPrecision, ClipPrecision, Quality, Pitch    byte
	FaceName                                       [32]uint16
}

type nonClientMetrics struct {
	Size                                                                uint32
	BorderWidth, ScrollWidth, ScrollHeight, CaptionWidth, CaptionHeight int32
	CaptionFont                                                         logFont
	SmCaptionWidth, SmCaptionHeight                                     int32
	SmCaptionFont                                                       logFont
	MenuWidth, MenuHeight                                               int32
	MenuFont, StatusFont, MessageFont                                   logFont
	PaddedBorderWidth                                                   int32
}

// noticeInput is what the service gives the notice's window.
type noticeInput struct {
	Caption string `json:"caption"`
	Text    string `json:"text"`
}

// noticeWindow is the window's own: its controls, the DPI its sizes are scaled by, where its OK is told.
type noticeWindow struct {
	edit, ok uintptr
	dpi      int32
	out      io.Writer
	pressed  bool
}

var shownNotice *noticeWindow // the window's procedure's (one window a process)

// NoticeWindow shows the notice read from in until its OK is pressed, then writes "ok" to out; its exit code: 0 after
// the OK, 1 when the notice can't be read or shown, 2 when the window ended otherwise (the session's end).
func NoticeWindow(in io.Reader, out io.Writer) int {
	b, err := io.ReadAll(io.LimitReader(in, MaxNoticeInput+1))
	var n noticeInput
	if err != nil || len(b) > MaxNoticeInput || json.Unmarshal(b, &n) != nil || n.Text == "" {
		return 1
	}
	runtime.LockOSThread() // a window's messages are its thread's
	procSetProcessDPIAware.Call()
	w := &noticeWindow{dpi: 96, out: out}
	if procGetDpiForSystem.Find() == nil {
		if d, _, _ := procGetDpiForSystem.Call(); d > 0 {
			w.dpi = int32(d)
		}
	}
	shownNotice = w
	var instance windows.Handle
	windows.GetModuleHandleEx(0, nil, &instance)
	class, _ := windows.UTF16PtrFromString("wmanagerActivityNotice")
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	wc := wndClassEx{WndProc: windows.NewCallback(noticeProc), Instance: instance, Cursor: windows.Handle(cursor),
		Background: colorBtnFace + 1, ClassName: class}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, _ := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return 1
	}
	sw, _, _ := procGetSystemMetrics.Call(smCXScreen)
	sh, _, _ := procGetSystemMetrics.Call(smCYScreen)
	width, height := min(w.px(640), int32(sw)*9/10), min(w.px(520), int32(sh)*9/10)
	caption, _ := windows.UTF16PtrFromString(n.Caption)
	hwnd, _, _ := procCreateWindowExW.Call(wsExTopmost|wsExControlParent, uintptr(unsafe.Pointer(class)),
		uintptr(unsafe.Pointer(caption)), wsCaption|wsThickFrame, uintptr((int32(sw)-width)/2),
		uintptr((int32(sh)-height)/2), uintptr(width), uintptr(height), 0, 0, uintptr(instance), 0)
	if hwnd == 0 {
		return 1
	}
	font := messageFont()
	editClass, _ := windows.UTF16PtrFromString("EDIT")
	w.edit, _, _ = procCreateWindowExW.Call(wsExClientEdge, uintptr(unsafe.Pointer(editClass)), 0,
		wsChild|wsVisible|wsVScroll|wsTabStop|esMultiline|esAutoVScroll|esReadOnly, 0, 0, 0, 0, hwnd, 0,
		uintptr(instance), 0)
	buttonClass, _ := windows.UTF16PtrFromString("BUTTON")
	okText, _ := windows.UTF16PtrFromString("OK")
	w.ok, _, _ = procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(buttonClass)), uintptr(unsafe.Pointer(okText)),
		wsChild|wsVisible|wsTabStop|bsDefPushButton, 0, 0, 0, 0, hwnd, idOK, uintptr(instance), 0)
	if w.edit == 0 || w.ok == 0 {
		return 1
	}
	for _, c := range []uintptr{w.edit, w.ok} {
		procSendMessageW.Call(c, wmSetFont, font, 1)
	}
	text, _ := windows.UTF16PtrFromString(n.Text)
	procSendMessageW.Call(w.edit, emSetLimitText, 0, 0) // the most an edit control holds, not 32,767 characters
	procSendMessageW.Call(w.edit, wmSetText, 0, uintptr(unsafe.Pointer(text)))
	w.layout(hwnd)
	procShowWindow.Call(hwnd, swShowNormal)
	procSetForegroundWindow.Call(hwnd)
	procSetFocus.Call(w.edit) // the text first: a key that wakes the screen, or typed elsewhere, doesn't press the OK
	var m winMsg
	for {
		if r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0); int32(r) <= 0 {
			break
		}
		if m.Message == wmKeyDown && w.key(hwnd, m.WParam) {
			continue
		}
		if r, _, _ := procIsDialogMessageW.Call(hwnd, uintptr(unsafe.Pointer(&m))); r != 0 {
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	if w.pressed {
		return 0
	}
	return 2
}

// key takes Tab (the text and the OK in turn) and Enter (the OK, once it has the focus) in the window: the text, a
// multi-line edit control, would keep them, the window being no dialog (trial 71). Enter in the text does nothing:
// the OK is the notice seen, pressed only on purpose.
func (w *noticeWindow) key(hwnd, vk uintptr) bool {
	focus, _, _ := procGetFocus.Call()
	switch vk {
	case vkTab:
		next := w.edit
		if focus == w.edit {
			next = w.ok
		}
		procSetFocus.Call(next)
		return true
	case vkReturn:
		if focus == w.ok {
			procSendMessageW.Call(hwnd, wmCommand, idOK, w.ok)
		}
		return true
	}
	return false
}

// px is a size in pixels at 96 DPI, at the window's.
func (w *noticeWindow) px(v int32) int32 { return v * w.dpi / 96 }

// layout places the text above and the OK at the window's bottom right.
func (w *noticeWindow) layout(hwnd uintptr) {
	var r windows.Rect
	procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&r)))
	m, bw, bh := w.px(12), w.px(96), w.px(28)
	cw, ch := r.Right-r.Left, r.Bottom-r.Top
	procMoveWindow.Call(w.edit, uintptr(m), uintptr(m), uintptr(max(cw-2*m, 0)), uintptr(max(ch-3*m-bh, 0)), 1)
	procMoveWindow.Call(w.ok, uintptr(max(cw-m-bw, 0)), uintptr(max(ch-m-bh, 0)), uintptr(bw), uintptr(bh), 1)
}

// messageFont is Windows' font of its messages (the system's default when it can't be read).
func messageFont() uintptr {
	var nc nonClientMetrics
	nc.Size = uint32(unsafe.Sizeof(nc))
	if r, _, _ := procSystemParametersInfoW.Call(spiNonClientMetric, uintptr(nc.Size), uintptr(unsafe.Pointer(&nc)),
		0); r == 0 {
		return 0
	}
	f, _, _ := procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&nc.MessageFont)))
	return f
}

// noticeProc is the window's procedure: its OK tells it pressed and ends it; closing it otherwise isn't taken.
func noticeProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	w := shownNotice
	switch msg {
	case wmCommand:
		if wparam&0xffff == idOK && !w.pressed {
			if _, err := w.out.Write([]byte("ok\n")); err == nil {
				w.pressed = true
			}
			procDestroyWindow.Call(hwnd)
		}
		return 0
	case wmClose:
		return 0 // Alt+F4: the notice stays until its OK
	case wmSize:
		w.layout(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wparam, lparam)
	return r
}
