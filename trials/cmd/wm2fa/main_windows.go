//go:build windows

// Command wm2fa runs the agent's side of trial F1 of v1.5 (docs/v1.5.md, its results in docs/trials.md) on a test
// virtual machine: a SYSTEM service answering the trial's Credential Provider (trials/cp) through a local pipe, a TOTP
// code checked for an account's SID against a secret only SYSTEM and the administrators read, a code used twice
// refused. It is not part of wmanager: requirement 45's parts take over what the trial shows.
//
//	wm2fa install     install and start the service wmtrial-2fa (as SYSTEM), its log in C:\ProgramData\wm-trial-2fa
//	wm2fa uninstall   stop and remove it
//	wm2fa secret <SID>   the secret (base32) read from standard input, kept for the account
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	svcName  = "wmtrial-2fa"
	dir      = `C:\ProgramData\wm-trial-2fa`
	pipeName = `\\.\pipe\wmtrial-2fa`
	// SYSTEM and the administrators all rights; signed-in accounts (a credential prompt runs the provider in the
	// asking program) read and write the pipe; no one over the network
	pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"
	dirSDDL  = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: wm2fa install | uninstall | secret <SID>")
	}
	switch os.Args[1] {
	case "install":
		install()
	case "uninstall":
		uninstall()
	case "service":
		check(svc.Run(svcName, &service{last: map[string]int64{}, fails: map[string][]time.Time{}}))
	case "secret":
		if len(os.Args) != 3 {
			fail("usage: wm2fa secret <SID>")
		}
		saveSecret(os.Args[2])
	default:
		fail("unknown command " + os.Args[1])
	}
}

func install() {
	makeDir()
	exe, err := os.Executable()
	check(err)
	m, err := mgr.Connect()
	check(err)
	defer m.Disconnect()
	s, err := m.CreateService(svcName, exe, mgr.Config{StartType: mgr.StartAutomatic, DisplayName: "wmanager trial F1"},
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

func makeDir() {
	sd, err := windows.SecurityDescriptorFromString(dirSDDL)
	check(err)
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	for _, d := range []string{dir, filepath.Join(dir, "secrets")} {
		p, _ := windows.UTF16PtrFromString(d)
		if err := windows.CreateDirectory(p, &sa); err != nil && err != windows.ERROR_ALREADY_EXISTS {
			fail(err.Error())
		}
	}
}

func saveSecret(sid string) {
	if _, err := windows.StringToSid(sid); err != nil {
		fail("not a SID")
	}
	makeDir()
	b, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && b == "" {
		fail("no secret on standard input")
	}
	secret := strings.ToUpper(strings.TrimSpace(b))
	if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret); err != nil {
		fail("the secret isn't base32")
	}
	check(os.WriteFile(filepath.Join(dir, "secrets", sid), []byte(secret), 0o600))
	fmt.Println("secret kept for", sid)
}

type service struct {
	mu    sync.Mutex
	log   *os.File
	last  map[string]int64       // the last time step taken, per SID: a code used twice is refused
	fails map[string][]time.Time // wrong codes per SID: 5 in 5 minutes stop it for 5 minutes
}

func (s *service) logf(format string, a ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintf(s.log, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
}

func (s *service) Execute(_ []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	makeDir()
	f, err := os.OpenFile(filepath.Join(dir, "service.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return true, 1
	}
	s.log = f
	go s.listen()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	s.logf("service running")
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			s.logf("service stopping")
			st <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
	return false, 0
}

func (s *service) listen() {
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		s.logf("pipe's descriptor: %v", err)
		return
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, _ := windows.UTF16PtrFromString(pipeName)
	for {
		h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			windows.PIPE_UNLIMITED_INSTANCES, 512, 512, 0, &sa)
		if err != nil {
			s.logf("pipe: %v", err)
			time.Sleep(time.Second)
			continue
		}
		if err := windows.ConnectNamedPipe(h, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
			windows.CloseHandle(h)
			continue
		}
		go s.serve(h)
	}
}

// serve answers one request: "<SID>\t<code>\n" gets "ok\n" or "no <why>\n".
func (s *service) serve(h windows.Handle) {
	defer windows.CloseHandle(h)
	defer windows.DisconnectNamedPipe(h)
	var pid uint32
	_ = windows.GetNamedPipeClientProcessId(h, &pid)
	caller := processName(pid)
	// read up to the line's end, at most 512 bytes (the handle stays this function's: no os.File around it)
	var req []byte
	buf := make([]byte, 512)
	for len(req) < 512 && !strings.Contains(string(req), "\n") {
		var n uint32
		if err := windows.ReadFile(h, buf, &n, nil); err != nil || n == 0 {
			s.logf("from pid %d (%s): no request: %v", pid, caller, err)
			return
		}
		req = append(req, buf[:n]...)
	}
	line := string(req)
	sid, code, ok := strings.Cut(strings.TrimSpace(line), "\t")
	answer := s.check(sid, code)
	if !ok {
		answer = "no malformed"
	}
	s.logf("from pid %d (%s): SID %s, a code of %d digits: %s", pid, caller, sid, len(code), answer)
	windows.WriteFile(h, []byte(answer+"\n"), nil, nil)
	windows.FlushFileBuffers(h)
}

func (s *service) check(sid, code string) string {
	if _, err := windows.StringToSid(sid); err != nil || len(code) != 6 {
		return "no malformed"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	recent := s.fails[sid][:0]
	for _, t := range s.fails[sid] {
		if now.Sub(t) < 5*time.Minute {
			recent = append(recent, t)
		}
	}
	s.fails[sid] = recent
	if len(recent) >= 5 {
		return "no too-many"
	}
	b, err := os.ReadFile(filepath.Join(dir, "secrets", sid))
	if err != nil {
		return "no unknown-account"
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return "no bad-secret"
	}
	step := now.Unix() / 30
	for _, st := range []int64{step, step - 1, step + 1} {
		if totp(key, st) == code {
			if st <= s.last[sid] {
				s.fails[sid] = append(s.fails[sid], now)
				return "no used-before"
			}
			s.last[sid] = st
			return "ok"
		}
	}
	s.fails[sid] = append(s.fails[sid], now)
	return "no wrong"
}

// totp is RFC 6238's code: HMAC-SHA1, 6 digits.
func totp(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

func processName(pid uint32) string {
	ph, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "?"
	}
	defer windows.CloseHandle(ph)
	buf := make([]uint16, 512)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(ph, 0, &buf[0], &n) != nil {
		return "?"
	}
	name := filepath.Base(windows.UTF16ToString(buf[:n]))
	var t windows.Token
	if windows.OpenProcessToken(ph, windows.TOKEN_QUERY, &t) == nil {
		defer t.Close()
		if u, err := t.GetTokenUser(); err == nil {
			if a, d, _, err := u.User.Sid.LookupAccount(""); err == nil {
				name += " as " + d + `\` + a
			}
		}
	}
	return name
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "wm2fa:", msg)
	os.Exit(1)
}
