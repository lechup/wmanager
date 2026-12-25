//go:build windows

package main

// Trial F7: safe mode, where LogonUI loads Windows' password provider alone (trial 58), the password then signing in
// with no code. The service, registered to start in safe mode too (SafeBoot\Minimal and SafeBoot\Network), watches
// the sessions there and signs out at once any session of an account with a factor of its own (a TOTP secret, a
// card's key or a FIDO2 credential kept for it): the password alone then opens no desktop that stays. Accounts with
// no factor are left, so the way back in stays an administrator's.

import (
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	wtsapi           = windows.NewLazySystemDLL("wtsapi32.dll")
	wtsLogoffSession = wtsapi.NewProc("WTSLogoffSession")
)

// safeMode tells safe mode by the value Windows sets only then: 1 minimal, 2 with networking.
func safeMode() uint64 {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SafeBoot\Option`,
		registry.QUERY_VALUE)
	if err != nil {
		return 0
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("OptionValue")
	if err != nil {
		return 0
	}
	return v
}

func hasFactor(sid string) bool {
	for _, p := range []string{filepath.Join(dir, "secrets", sid+".sealed"), filepath.Join(pivDir(), sid+".pub"),
		filepath.Join(fidoDir(), sid+".cred")} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func (s *service) guardSafeMode(mode uint64) {
	s.logf("safe mode (%d): the sessions of accounts with a factor are signed out", mode)
	told := map[uint32]time.Time{}
	for {
		var infos *windows.WTS_SESSION_INFO
		var n uint32
		if err := windows.WTSEnumerateSessions(0, 0, 1, &infos, &n); err == nil {
			for _, si := range unsafe.Slice(infos, n) {
				if si.SessionID == 0 || time.Since(told[si.SessionID]) < 10*time.Second {
					continue
				}
				var tok windows.Token
				if windows.WTSQueryUserToken(si.SessionID, &tok) != nil {
					continue // no one signed in there
				}
				u, err := tok.GetTokenUser()
				tok.Close()
				if err != nil {
					continue
				}
				sid := u.User.Sid.String()
				told[si.SessionID] = time.Now()
				if !hasFactor(sid) {
					s.logf("safe mode: session %d of %s, no factor, left", si.SessionID, sid)
					continue
				}
				r, _, e := wtsLogoffSession.Call(0, uintptr(si.SessionID), 0)
				if r == 0 {
					s.logf("safe mode: session %d of %s (a factor's account) NOT signed out: %v", si.SessionID, sid, e)
				} else {
					s.logf("safe mode: session %d of %s (a factor's account) signed out", si.SessionID, sid)
				}
			}
			windows.WTSFreeMemory(uintptr(unsafe.Pointer(infos)))
		}
		time.Sleep(250 * time.Millisecond)
	}
}
