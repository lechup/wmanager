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
		filepath.Join(fidoDir(), sid+".cred"), filepath.Join(certDir(), sid+".upn")} {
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

var wtsDisconnectSession = wtsapi.NewProc("WTSDisconnectSession")

// guardSession is trial F9's session guard outside safe mode: a sign-in or an unlock of an account with a factor that
// LogonUI got no "ok" for within the last minute (a provider failing, Windows' own tile come back) is signed out, an
// unlock sent back to the sign-in screen (the session disconnected, kept). Each "ok" is taken once.
func (s *service) guardSession(id uint32, unlock bool) {
	what := "sign-in"
	if unlock {
		what = "unlock"
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(id, &tok); err != nil { // the trial fails open here; the design: closed
		s.logf("guard: %s of session %d, its user not read: %v", what, id, err)
		return
	}
	u, err := tok.GetTokenUser()
	tok.Close()
	if err != nil {
		return
	}
	sid := u.User.Sid.String()
	if !hasFactor(sid) {
		s.logf("guard: %s of session %d by %s, no factor, left", what, id, sid)
		return
	}
	s.mu.Lock()
	at, ok := s.oks[sid]
	delete(s.oks, sid)
	s.mu.Unlock()
	if ok && time.Since(at) < time.Minute {
		s.logf("guard: %s of session %d by %s, the code given %d ms before", what, id, sid, time.Since(at).Milliseconds())
		return
	}
	proc, verb := wtsLogoffSession, "signed out"
	if unlock {
		proc, verb = wtsDisconnectSession, "sent back to the sign-in screen"
	}
	if r, _, e := proc.Call(0, uintptr(id), 0); r == 0 {
		s.logf("guard: %s of session %d by %s with no code: NOT %s: %v", what, id, sid, verb, e)
	} else {
		s.logf("guard: %s of session %d by %s with no code: %s", what, id, sid, verb)
	}
}
