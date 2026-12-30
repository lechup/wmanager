package winagent

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/activity"
)

// Windows' event logs and audit policy, by their own functions (wevtapi.dll, advapi32.dll): no text of Windows' own
// language read, as auditpol's and wevtutil's are (part 44b, docs/v1.5.md "What a computer gathers").

var (
	wevtapi                         = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery                    = wevtapi.NewProc("EvtQuery")
	procEvtNext                     = wevtapi.NewProc("EvtNext")
	procEvtRender                   = wevtapi.NewProc("EvtRender")
	procEvtClose                    = wevtapi.NewProc("EvtClose")
	procEvtClearLog                 = wevtapi.NewProc("EvtClearLog")
	procEvtOpenChannelConfig        = wevtapi.NewProc("EvtOpenChannelConfig")
	procEvtGetChannelConfigProperty = wevtapi.NewProc("EvtGetChannelConfigProperty")
	procEvtSetChannelConfigProperty = wevtapi.NewProc("EvtSetChannelConfigProperty")
	procEvtSaveChannelConfig        = wevtapi.NewProc("EvtSaveChannelConfig")

	advapi32                   = windows.NewLazySystemDLL("advapi32.dll")
	procAuditQuerySystemPolicy = advapi32.NewProc("AuditQuerySystemPolicy")
	procAuditSetSystemPolicy   = advapi32.NewProc("AuditSetSystemPolicy")
	procAuditFree              = advapi32.NewProc("AuditFree")
)

// wevtapi's flags and properties
const (
	evtQueryChannelPath      = 0x1
	evtQueryForwardDirection = 0x100
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1

	evtChannelConfigEnabled        = 0
	evtChannelLoggingConfigMaxSize = 8

	evtVarTypeNull    = 0
	evtVarTypeBoolean = 13
	evtVarTypeUInt64  = 10
)

// evtVariant is EVT_VARIANT: its value (the union's 8 bytes), the count of an array, its type.
type evtVariant struct {
	Value uint64
	Count uint32
	Type  uint32
}

func evtClose(h uintptr) {
	if h != 0 {
		procEvtClose.Call(h)
	}
}

// evtCall calls a wevtapi function that returns a BOOL, its error Windows' own: the pointers its arguments were
// converted from, in the call, kept alive (and where they are) through it, as by LazyProc.Call.
//
//go:uintptrescapes
func evtCall(p *windows.LazyProc, args ...uintptr) error {
	r, _, err := p.Call(args...)
	if r == 0 {
		if errno, ok := err.(windows.Errno); ok && errno != 0 {
			return errno
		}
		return fmt.Errorf("%s failed", p.Name)
	}
	return nil
}

// queryEvents reads a log's events the XPath query selects, oldest first, at most max, handing each one's XML to fn:
// how many were read.
func queryEvents(channel, query string, max int, fn func(xml []byte) error) (int, error) {
	return queryEventsFlags(channel, query, max, evtQueryForwardDirection, fn)
}

// queryEventsFlags is queryEvents in the direction flags give (evtQueryForwardDirection, evtQueryReverseDirection).
func queryEventsFlags(channel, query string, max int, flags uintptr, fn func(xml []byte) error) (int, error) {
	c, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	q, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return 0, err
	}
	h, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(q)), evtQueryChannelPath|flags)
	if h == 0 {
		return 0, fmt.Errorf("the log %s: %w", channel, err)
	}
	defer evtClose(h)
	var events [64]uintptr
	buf := make([]uint16, 4096)
	read := 0
	for read < max {
		var n uint32
		if err := evtCall(procEvtNext, h, uintptr(min(len(events), max-read)), uintptr(unsafe.Pointer(&events[0])),
			5000, 0, uintptr(unsafe.Pointer(&n))); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				return read, nil
			}
			return read, fmt.Errorf("the log %s: %w", channel, err)
		}
		var ferr error
		for _, e := range events[:n] {
			if ferr == nil {
				var b []byte
				if b, buf, ferr = renderXML(e, buf); ferr == nil {
					ferr = fn(b)
				}
				read++
			}
			evtClose(e)
		}
		if ferr != nil {
			return read, ferr
		}
	}
	return read, nil
}

// renderXML is an event's XML in UTF-8, buf grown as it needs.
func renderXML(e uintptr, buf []uint16) ([]byte, []uint16, error) {
	for range 2 {
		var used, props uint32
		err := evtCall(procEvtRender, 0, e, evtRenderEventXML, uintptr(2*len(buf)), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			if used > 2*1024*1024 {
				return nil, buf, fmt.Errorf("an event of %d bytes", used)
			}
			buf = make([]uint16, used/2+1)
			continue
		}
		if err != nil {
			return nil, buf, fmt.Errorf("an event's XML: %w", err)
		}
		return []byte(windows.UTF16ToString(buf[:used/2])), buf, nil
	}
	return nil, buf, errors.New("an event's XML: its size changed")
}

// logRecords is a log's oldest and newest records' numbers (0 and 0 when it is empty), from its first event each way:
// what EvtGetLogInfo gives (its oldest record and its count) doesn't hold on every computer (on the CI's runner: 1
// and 15,326 for records numbered from 562,000 on).
func logRecords(channel string) (oldest, newest int64, err error) {
	first := func(flags uintptr) (int64, error) {
		var r int64
		_, err := queryEventsFlags(channel, "*", 1, flags, func(b []byte) error {
			var err error
			r, err = activity.RecordOf(b) // its number only: another's text in it doesn't stop the reads
			return err
		})
		return r, err
	}
	if oldest, err = first(evtQueryForwardDirection); err != nil || oldest == 0 {
		return 0, 0, err
	}
	if newest, err = first(evtQueryReverseDirection); err != nil {
		return 0, 0, err
	}
	return oldest, newest, nil
}

// clearLog clears a log (no copy kept); Windows goes on numbering its records, and writes the clear in the System
// log (104).
func clearLog(channel string) error {
	c, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return err
	}
	if err := evtCall(procEvtClearLog, 0, uintptr(unsafe.Pointer(c)), 0, 0); err != nil {
		return fmt.Errorf("the log %s cleared: %w", channel, err)
	}
	return nil
}

// channelConfig is a log's settings: on or off, and its largest size in bytes.
type channelConfig struct {
	Enabled bool
	MaxSize uint64
}

// openChannel opens a log's settings.
func openChannel(channel string) (uintptr, error) {
	c, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	h, _, err := procEvtOpenChannelConfig.Call(0, uintptr(unsafe.Pointer(c)), 0)
	if h == 0 {
		return 0, fmt.Errorf("the log %s's settings: %w", channel, err)
	}
	return h, nil
}

func readChannel(channel string) (channelConfig, error) {
	h, err := openChannel(channel)
	if err != nil {
		return channelConfig{}, err
	}
	defer evtClose(h)
	get := func(id uintptr, want uint32) (uint64, error) {
		var v evtVariant
		var used uint32
		if err := evtCall(procEvtGetChannelConfigProperty, h, id, 0, unsafe.Sizeof(v), uintptr(unsafe.Pointer(&v)),
			uintptr(unsafe.Pointer(&used))); err != nil {
			return 0, fmt.Errorf("the log %s's settings: %w", channel, err)
		}
		if v.Type != want {
			return 0, fmt.Errorf("the log %s's settings: a property of type %d", channel, v.Type)
		}
		return v.Value, nil
	}
	on, err := get(evtChannelConfigEnabled, evtVarTypeBoolean)
	if err != nil {
		return channelConfig{}, err
	}
	size, err := get(evtChannelLoggingConfigMaxSize, evtVarTypeUInt64)
	if err != nil {
		return channelConfig{}, err
	}
	return channelConfig{Enabled: uint32(on) != 0, MaxSize: size}, nil
}

// setChannel sets a log on or off (enabled not nil) and its largest size (size not 0), and saves them.
func setChannel(channel string, enabled *bool, size uint64) error {
	h, err := openChannel(channel)
	if err != nil {
		return err
	}
	defer evtClose(h)
	if enabled != nil {
		v := evtVariant{Type: evtVarTypeBoolean}
		if *enabled {
			v.Value = 1
		}
		if err := evtCall(procEvtSetChannelConfigProperty, h, evtChannelConfigEnabled, 0, uintptr(unsafe.Pointer(&v))); err != nil {
			return fmt.Errorf("the log %s on or off: %w", channel, err)
		}
	}
	if size != 0 {
		v := evtVariant{Type: evtVarTypeUInt64, Value: size}
		if err := evtCall(procEvtSetChannelConfigProperty, h, evtChannelLoggingConfigMaxSize, 0, uintptr(unsafe.Pointer(&v))); err != nil {
			return fmt.Errorf("the log %s's size: %w", channel, err)
		}
	}
	if err := evtCall(procEvtSaveChannelConfig, h, 0); err != nil {
		return fmt.Errorf("the log %s's settings saved: %w", channel, err)
	}
	return nil
}

// The audit policy's flags (AUDIT_POLICY_INFORMATION's AuditingInformation)
const (
	auditSuccess = 0x1
	auditFailure = 0x2
	auditNone    = 0x4
)

// auditProcessCreation is the audit's subcategory of process creation, by its GUID (its name is translated).
var auditProcessCreation = windows.GUID{Data1: 0x0CCE922B, Data2: 0x69AE, Data3: 0x11D9,
	Data4: [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}

// auditPolicyInformation is AUDIT_POLICY_INFORMATION.
type auditPolicyInformation struct {
	SubCategory         windows.GUID
	AuditingInformation uint32
	Category            windows.GUID
}

// withSecurityPrivilege runs fn on a thread whose token has SeSecurityPrivilege on (the audit policy's functions ask
// it; the service's own token has it, off): the thread's own copy of the token, so the service's isn't changed.
func withSecurityPrivilege(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		return fmt.Errorf("the audit policy: %w", err)
	}
	defer windows.RevertToSelf()
	var t windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, false, &t); err != nil {
		return fmt.Errorf("the audit policy: %w", err)
	}
	defer t.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeSecurityPrivilege"), &luid); err != nil {
		return fmt.Errorf("the audit policy: %w", err)
	}
	p := windows.Tokenprivileges{PrivilegeCount: 1}
	p.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(t, false, &p, 0, nil, nil); err != nil {
		return fmt.Errorf("the audit policy: SeSecurityPrivilege: %w", err)
	}
	// A token without it is told by the audit's own function (ERROR_PRIVILEGE_NOT_HELD): AdjustTokenPrivileges
	// succeeds with ERROR_NOT_ALL_ASSIGNED
	return fn()
}

// auditPolicy is a subcategory's audit: its flags, success and failure.
func auditPolicy(sub windows.GUID) (uint32, error) {
	var flags uint32
	err := withSecurityPrivilege(func() error {
		var info *auditPolicyInformation
		r, _, err := procAuditQuerySystemPolicy.Call(uintptr(unsafe.Pointer(&sub)), 1, uintptr(unsafe.Pointer(&info)))
		if byte(r) == 0 {
			return fmt.Errorf("the audit policy: %w", err)
		}
		flags = info.AuditingInformation & (auditSuccess | auditFailure)
		procAuditFree.Call(uintptr(unsafe.Pointer(info)))
		return nil
	})
	return flags, err
}

// setAuditPolicy sets a subcategory's audit to flags (success and failure; none: neither).
func setAuditPolicy(sub windows.GUID, flags uint32) error {
	if flags &= auditSuccess | auditFailure; flags == 0 {
		flags = auditNone
	}
	return withSecurityPrivilege(func() error {
		info := auditPolicyInformation{SubCategory: sub, AuditingInformation: flags}
		r, _, err := procAuditSetSystemPolicy.Call(uintptr(unsafe.Pointer(&info)), 1)
		if byte(r) == 0 {
			return fmt.Errorf("the audit policy set: %w", err)
		}
		return nil
	})
}
