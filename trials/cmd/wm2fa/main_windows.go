//go:build windows

// Command wm2fa runs the agent's side of trials F1 to F9 of v1.5 (docs/v1.5.md, their results in docs/trials.md) on a
// test virtual machine: a SYSTEM service answering the trial's Credential Provider (trials/cp) through a local pipe; a
// TOTP code checked for an account's SID against a secret sealed by the TPM (F2, tpm_windows.go), a code used twice
// refused, five wrong ones in five minutes stopping the account for five; a recovery code taken once (F5), only its
// SHA-256 kept; a smart card's key signing a challenge, its PIN in the code field (F4, piv_windows.go); a FIDO2 key's
// assertion, the key touched (F3, ctap.go and fido_windows.go); a domain account's SID as a local one's (F6); in safe
// mode, a factor's account signed out (F7, safemode_windows.go); a card's own certificate from a company's CA checked
// offline (F8, pki.go and cardcert_windows.go); outside safe mode, a sign-in or an unlock with no code given for it
// ended (F9, the session guard in safemode_windows.go). It is not part of wmanager: requirement 45's parts take over
// what the trials show.
//
//	wm2fa install          install and start the service wmtrial-2fa (as SYSTEM), its log in C:\ProgramData\wm-trial-2fa
//	wm2fa uninstall        stop and remove it
//	wm2fa secret <SID>     the TOTP secret (base32) read from standard input, sealed to the TPM's key for the account
//	wm2fa recovery <SID>   recovery codes read from standard input, one a line, their hashes kept for the account
//	wm2fa piv-enroll <SID> a key made on the smart card (its PIN on standard input), its public key kept
//	wm2fa fido-enroll <SID> a credential made on the FIDO2 key (touched), its id and public key kept
//	wm2fa piv-put-cert <SID> <cert>      the certificate written onto the card for piv-enroll's key (PIN on stdin)
//	wm2fa piv-cert-trust <CA> <list>     the company's CA and revocation list kept
//	wm2fa piv-cert-account <SID> <UPN>   the account's factor: the card's certificate for the UPN
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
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
	// SYSTEM's, as the provider checks; SYSTEM and the administrators all rights; signed-in accounts (a credential
	// prompt runs the provider in the asking program) read and write the pipe but don't make instances of it
	// (0x12019b: FILE_GENERIC_READ and FILE_WRITE_DATA, no FILE_CREATE_PIPE_INSTANCE, which GENERIC_WRITE had: found
	// in the trials' review); no one over the network
	pipeSDDL = "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)"
	dirSDDL  = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: wm2fa install | uninstall | secret <SID> | recovery <SID> | piv-enroll <SID> | " +
			"fido-enroll <SID> | piv-put-cert <SID> <cert> | piv-cert-trust <CA> <list> | piv-cert-account <SID> <UPN>")
	}
	switch os.Args[1] {
	case "install":
		install()
	case "uninstall":
		uninstall()
	case "service":
		check(svc.Run(svcName, &service{last: map[string]int64{}, fails: map[string][]time.Time{},
			oks: map[string]time.Time{}}))
	case "secret":
		if len(os.Args) != 3 {
			fail("usage: wm2fa secret <SID>")
		}
		saveSecret(os.Args[2])
	case "recovery":
		if len(os.Args) != 3 {
			fail("usage: wm2fa recovery <SID>")
		}
		saveRecovery(os.Args[2])
	case "piv-enroll":
		if len(os.Args) != 3 {
			fail("usage: wm2fa piv-enroll <SID>")
		}
		pivEnroll(os.Args[2])
	case "piv-put-cert", "piv-cert-trust", "piv-cert-account":
		if len(os.Args) != 4 {
			fail("usage: wm2fa " + os.Args[1] + " <two arguments>")
		}
		map[string]func(string, string){"piv-put-cert": pivPutCert, "piv-cert-trust": pivCertTrust,
			"piv-cert-account": pivCertAccount}[os.Args[1]](os.Args[2], os.Args[3])
	case "fido-enroll":
		if len(os.Args) != 3 {
			fail("usage: wm2fa fido-enroll <SID>")
		}
		fidoEnroll(os.Args[2])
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
	cfg := mgr.Config{StartType: mgr.StartAutomatic, DisplayName: "wmanager trials F1 to F9"}
	s, err := m.CreateService(svcName, exe, cfg, "service")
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
	dirs := []string{dir, filepath.Join(dir, "secrets"), filepath.Join(dir, "recovery"), pivDir(), fidoDir(), certDir()}
	for _, d := range dirs {
		p, _ := windows.UTF16PtrFromString(d)
		err := windows.CreateDirectory(p, &sa)
		if err == windows.ERROR_ALREADY_EXISTS {
			// made before by someone else, a standard user can plant keys in it (found in the trials' review)
			info, err := windows.GetNamedSecurityInfo(d, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
			check(err)
			owner, _, err := info.Owner()
			check(err)
			if !owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
				fail(d + " is someone else's (" + owner.String() + "): remove it first")
			}
		} else if err != nil {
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
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(b)))
	if err != nil {
		fail("the secret isn't base32")
	}
	if len(secret) < 16 {
		fail("the secret is shorter than 16 bytes") // an empty one would make codes anyone computes
	}
	sealed, err := seal(secret)
	check(err)
	check(os.WriteFile(filepath.Join(dir, "secrets", sid+".sealed"), sealed, 0o600))
	fmt.Printf("secret sealed for %s (%d bytes)\n", sid, len(sealed))
}

// normalRecovery is a recovery code without its dashes and spaces, upper case: 16 base32 characters (80 bits).
func normalRecovery(c string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(c)))
}

func recoveryHash(c string) string {
	sum := sha256.Sum256([]byte(normalRecovery(c)))
	return hex.EncodeToString(sum[:])
}

func saveRecovery(sid string) {
	if _, err := windows.StringToSid(sid); err != nil {
		fail("not a SID")
	}
	makeDir()
	var hashes []string
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if c := normalRecovery(sc.Text()); c != "" {
			if len(c) != 16 {
				fail("a recovery code isn't 16 characters")
			}
			hashes = append(hashes, recoveryHash(c))
		}
	}
	check(os.WriteFile(filepath.Join(dir, "recovery", sid), []byte(strings.Join(hashes, "\n")+"\n"), 0o600))
	fmt.Printf("%d recovery codes' hashes kept for %s\n", len(hashes), sid)
}

type service struct {
	mu    sync.Mutex
	log   *os.File
	key   uintptr                // the TPM's key, 0 when it couldn't be opened
	last  map[string]int64       // the last time step taken, per SID: a code used twice is refused
	fails map[string][]time.Time // wrong codes per SID: 5 in 5 minutes stop it for 5 minutes
	oks   map[string]time.Time   // trial F9: the last "ok" given to LogonUI per SID, taken by the session guard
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
	if _, key, err := tpmKey(); err != nil {
		s.logf("the TPM's key: %v", err)
	} else {
		s.key = key
		s.logf("the TPM's key open, its public key written")
	}
	go s.listen()
	if m := safeMode(); m != 0 {
		go s.guardSafeMode(m)
	}
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	s.logf("service running")
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.SessionChange:
			if c.EventType == windows.WTS_SESSION_LOGON || c.EventType == windows.WTS_SESSION_UNLOCK {
				// EventData is Windows' pointer to the notification, read as one (go vet's check kept)
				n := (*windows.WTSSESSION_NOTIFICATION)(*(*unsafe.Pointer)(unsafe.Pointer(&c.EventData)))
				go s.guardSession(n.SessionID, c.EventType == windows.WTS_SESSION_UNLOCK)
			}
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
	first := uint32(windows.FILE_FLAG_FIRST_PIPE_INSTANCE) // the name taken already: someone else's pipe, not served
	for {
		h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|first,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			windows.PIPE_UNLIMITED_INSTANCES, 512, 512, 0, &sa)
		if err != nil {
			s.logf("pipe: %v", err)
			time.Sleep(time.Second)
			continue
		}
		first = 0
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
	// only the line's end cut: an empty code (a FIDO2 key's account) leaves the tab last
	sid, code, ok := strings.Cut(strings.TrimRight(line, "\r\n"), "\t")
	answer := "no malformed"
	if ok {
		answer = s.check(sid, code)
	}
	s.logf("from pid %d (%s): SID %s, a code of %d characters: %s", pid, caller, sid, len(code), answer)
	if answer == "ok" && strings.HasPrefix(strings.ToLower(caller), "logonui.exe") { // "LogonUI.exe as ..."
		s.mu.Lock()
		s.oks[sid] = time.Now()
		s.mu.Unlock()
	}
	windows.WriteFile(h, []byte(answer+"\n"), nil, nil)
	windows.FlushFileBuffers(h)
}

func (s *service) check(sid, code string) string {
	if _, err := windows.StringToSid(sid); err != nil || len(code) > 24 {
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
	if len(normalRecovery(code)) == 16 {
		// a recovery code first, whatever the account's factor: it is for the factor lost (found in the trials'
		// review: a key's or card's account never reached it, and the card took it as a PIN)
		return s.takeRecovery(sid, code, now)
	}
	if _, err := os.Stat(filepath.Join(fidoDir(), sid+".cred")); err == nil {
		// the trial's rule: an account with a FIDO2 credential touches its key, the code field left as it is; the
		// lock left while the key waits for a touch, other accounts' checks not held up
		t0 := time.Now()
		s.mu.Unlock()
		answer, err := fidoCheck(sid)
		s.mu.Lock()
		s.logfLocked("the FIDO2 key for %s: %s in %d ms (%v)", sid, answer, time.Since(t0).Milliseconds(), err)
		if answer != "ok" {
			s.fails[sid] = append(s.fails[sid], now)
		}
		return answer
	}
	if len(code) < 4 {
		return "no malformed"
	}
	if _, err := os.Stat(filepath.Join(certDir(), sid+".upn")); err == nil {
		// the trial's rule: an account with a card's certificate gives the card's PIN in the code field (F8)
		t0 := time.Now()
		s.mu.Unlock()
		answer, err := certCheck(sid, code)
		s.mu.Lock()
		s.logfLocked("the card's certificate for %s: %s in %d ms (%v)", sid, answer, time.Since(t0).Milliseconds(), err)
		if answer != "ok" {
			s.fails[sid] = append(s.fails[sid], now)
		}
		return answer
	}
	if _, err := os.Stat(filepath.Join(pivDir(), sid+".pub")); err == nil {
		// the trial's rule: an account with a card's key gives the card's PIN in the code field
		t0 := time.Now()
		s.mu.Unlock()
		answer, err := pivCheck(sid, code)
		s.mu.Lock()
		s.logfLocked("the card for %s: %s in %d ms (%v)", sid, answer, time.Since(t0).Milliseconds(), err)
		if answer != "ok" {
			s.fails[sid] = append(s.fails[sid], now)
		}
		return answer
	}
	if len(code) != 6 {
		return "no malformed"
	}
	sealed, err := os.ReadFile(filepath.Join(dir, "secrets", sid+".sealed"))
	if err != nil {
		return "no unknown-account"
	}
	t0 := time.Now()
	key, err := unseal(s.key, sealed)
	took := time.Since(t0)
	if err != nil {
		s.logfLocked("unseal for %s: %v", sid, err)
		return "no tpm"
	}
	defer clear(key)
	s.logfLocked("unsealed in the TPM in %d ms", took.Milliseconds())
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

// takeRecovery takes a recovery code once: its hash found and removed from the account's file.
func (s *service) takeRecovery(sid, code string, now time.Time) string {
	p := filepath.Join(dir, "recovery", sid)
	b, err := os.ReadFile(p)
	if err != nil {
		return "no unknown-account"
	}
	h := recoveryHash(code)
	var left []string
	found := false
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l == "" {
			continue
		}
		if !found && hmac.Equal([]byte(l), []byte(h)) {
			found = true
			continue
		}
		left = append(left, l)
	}
	if !found {
		s.fails[sid] = append(s.fails[sid], now)
		return "no wrong"
	}
	if err := os.WriteFile(p, []byte(strings.Join(left, "\n")+"\n"), 0o600); err != nil {
		return "no not-kept"
	}
	s.logfLocked("a recovery code taken for %s, %d left", sid, len(left))
	return "ok"
}

// logfLocked logs with s.mu held already.
func (s *service) logfLocked(format string, a ...any) {
	fmt.Fprintf(s.log, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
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
