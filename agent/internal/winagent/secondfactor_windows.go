package winagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/secondfactor"
)

// The second factor's pipe (v1.5, part 45b; docs/v1.5.md "The provider and the agent"): SYSTEM's, its first instance
// made by the agent (FILE_FLAG_FIRST_PIPE_INSTANCE), so no one else answers for it; the signed-in accounts read and
// write it (Windows' credential prompt runs the provider as the account) but make no instance of it
// (0x12019b: read and write without FILE_CREATE_PIPE_INSTANCE), and no one from the network reaches it. The provider
// opens it for identification only: the agent reads who asks, and can't act as them.
// (A variable for the tests, run as an administrator, who can't make SYSTEM an owner.)
var secondFactorPipeSDDL = "O:SYD:P(A;;GA;;;SY)(A;;0x12019b;;;AU)"

// The bounds of one ask: its whole time (a variable for the tests), and the asks served at once (more wait for the
// next instance).
var secondFactorAskTime = 10 * time.Second

const secondFactorAtOnce = 16

var (
	modAdvapi32                     = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonateNamedPipeClient  = modAdvapi32.NewProc("ImpersonateNamedPipeClient")
	errSecondFactorStopped          = errors.New("second factor: the pipe stopped")
	errSecondFactorPipeTaken        = errors.New("second factor: the pipe's name is taken: another program answers for it")
	errSecondFactorAskTookTooLong   = errors.New("second factor: the ask took longer than its time")
	errSecondFactorRequestTooLong   = errors.New("second factor: a request longer than a line")
	errSecondFactorImpersonationBad = errors.New("second factor: the asker's token not left")
)

// ServeSecondFactor serves the provider's pipe until ctx ends, each request answered by check with who asks (their
// token's user). An instance of it is there as long as it serves, so no one else makes the pipe between two asks; the
// name taken at its start by a program not SYSTEM's is ended and taken again; by SYSTEM's (another agent), it is an
// error, and nothing is served.
func ServeSecondFactor(ctx context.Context, check func(secondfactor.Asker, []byte) []byte, log *slog.Logger) error {
	sd, err := windows.SecurityDescriptorFromString(secondFactorPipeSDDL)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, _ := windows.UTF16PtrFromString(secondfactor.PipeName)
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(stop)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			windows.SetEvent(stop)
		case <-done:
		}
	}()
	instance := func(first bool) (windows.Handle, error) {
		flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
		if first {
			flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
		}
		h, err := windows.CreateNamedPipe(name, flags,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, sa)
		if first && (errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY)) {
			return h, fmt.Errorf("%w (%v)", errSecondFactorPipeTaken, err)
		}
		return h, err
	}
	next, err := instance(true)
	for try := 0; errors.Is(err, errSecondFactorPipeTaken) && try < 5; try++ {
		// Another program holds the name (one a signed-in account started while the agent wasn't serving, trial 73):
		// no one signs in while it does, so it is ended, unless it is SYSTEM's, and the name taken again
		who, kerr := endPipeHolder(name)
		log.Warn("second factor: the pipe's name held by another program", "process", who, "ended", kerr == nil, "err", kerr)
		if kerr != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
		next, err = instance(true)
	}
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	busy := make(chan struct{}, secondFactorAtOnce)
	for {
		if err := pipeConnect(next, stop); err != nil {
			windows.CloseHandle(next)
			if errors.Is(err, errSecondFactorStopped) {
				return nil
			}
			return fmt.Errorf("second factor: the pipe's connection: %w", err)
		}
		cur := next
		// The next instance before this one is served: one is there all the time
		if next, err = instance(false); err != nil {
			windows.CloseHandle(cur)
			return fmt.Errorf("second factor: the pipe's next instance: %w", err)
		}
		select {
		case busy <- struct{}{}:
		case <-ctx.Done():
			windows.CloseHandle(cur)
			windows.CloseHandle(next)
			return nil
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-busy }()
			if err := serveSecondFactor(cur, stop, check); err != nil && !errors.Is(err, errSecondFactorStopped) {
				log.Warn("second factor: an ask not answered", "err", err)
			}
		}()
	}
}

// endPipeHolder ends the program that holds the pipe's name, found by connecting to it (nothing written), unless it
// runs as SYSTEM or is this one: what it was, for the log. The process id the pipe gives is its server's word (a
// pipe's attribute, which its server can set), so a process is ended only when its account is the pipe's owner: a
// signed-in account's program can have only its own account's ended.
func endPipeHolder(name *uint16) (string, error) {
	c, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING,
		windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
	if err != nil {
		return "", fmt.Errorf("the holder not reached: %w", err)
	}
	var pid uint32
	err = windows.GetNamedPipeServerProcessId(c, &pid)
	var owner *windows.SID
	if err == nil {
		var sd *windows.SECURITY_DESCRIPTOR
		if sd, err = windows.GetSecurityInfo(c, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION); err == nil {
			owner, _, err = sd.Owner()
		}
		if err == nil && owner == nil {
			err = errors.New("no owner")
		}
	}
	windows.CloseHandle(c)
	if err != nil {
		return "", fmt.Errorf("the holder not read: %w", err)
	}
	if pid == windows.GetCurrentProcessId() {
		return fmt.Sprint(pid), errors.New("the holder is this program: not ended")
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return fmt.Sprint(pid), err
	}
	defer windows.CloseHandle(p)
	who := fmt.Sprint(pid)
	var tok windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &tok); err != nil {
		return who, fmt.Errorf("the holder's account not read: %w", err)
	}
	u, err := tok.GetTokenUser()
	tok.Close()
	if err != nil {
		return who, fmt.Errorf("the holder's account not read: %w", err)
	}
	who += " " + u.User.Sid.String()
	if u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return who, errors.New("the holder is SYSTEM's: not ended")
	}
	if !u.User.Sid.Equals(owner) {
		return who, fmt.Errorf("the process isn't of the pipe's owner %s: not ended", owner)
	}
	return who, windows.TerminateProcess(p, 1)
}

// serveSecondFactor reads one request, finds who asks and writes the answer, all within secondFactorAskTime.
func serveSecondFactor(h windows.Handle, stop windows.Handle, check func(secondfactor.Asker, []byte) []byte) error {
	defer windows.CloseHandle(h)
	defer windows.DisconnectNamedPipe(h)
	deadline := time.Now().Add(secondFactorAskTime)
	var line []byte
	buf := make([]byte, 512)
	for !bytes.HasSuffix(line, []byte("\n")) {
		if len(line) > secondfactor.MaxRequest {
			return errSecondFactorRequestTooLong
		}
		n, err := pipeIO(h, stop, deadline, func(o *windows.Overlapped) error {
			return windows.ReadFile(h, buf, nil, o)
		})
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("second factor: the asker left before a line")
		}
		line = append(line, buf[:n]...)
	}
	asker, err := pipeAsker(h)
	if err != nil {
		return err
	}
	reply := check(asker, line)
	clear(line)
	_, err = pipeIO(h, stop, deadline, func(o *windows.Overlapped) error {
		return windows.WriteFile(h, reply, nil, o)
	})
	if err == nil {
		windows.FlushFileBuffers(h)
	}
	return err
}

// pipeConnect waits for the next asker, or the stop.
func pipeConnect(h, stop windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	o := &windows.Overlapped{HEvent: ev}
	switch err := windows.ConnectNamedPipe(h, o); {
	case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED):
		return nil
	case !errors.Is(err, windows.ERROR_IO_PENDING):
		return err
	}
	r, err := windows.WaitForMultipleObjects([]windows.Handle{ev, stop}, false, windows.INFINITE)
	if err != nil || r != windows.WAIT_OBJECT_0 {
		windows.CancelIoEx(h, o)
		var n uint32
		windows.GetOverlappedResult(h, o, &n, true)
		if err != nil {
			return err
		}
		return errSecondFactorStopped
	}
	var n uint32
	return windows.GetOverlappedResult(h, o, &n, false)
}

// pipeIO runs one overlapped read or write, until the deadline or the stop.
func pipeIO(h, stop windows.Handle, deadline time.Time, start func(*windows.Overlapped) error) (uint32, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	o := &windows.Overlapped{HEvent: ev}
	var n uint32
	if err := start(o); err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) {
			return 0, nil
		}
		return 0, err
	}
	wait := time.Until(deadline)
	if wait < 0 {
		wait = 0
	}
	r, err := windows.WaitForMultipleObjects([]windows.Handle{ev, stop}, false, uint32(wait/time.Millisecond))
	if err != nil || r != windows.WAIT_OBJECT_0 {
		windows.CancelIoEx(h, o)
		windows.GetOverlappedResult(h, o, &n, true)
		switch {
		case err != nil:
			return 0, err
		case r == uint32(windows.WAIT_TIMEOUT):
			return 0, errSecondFactorAskTookTooLong
		}
		return 0, errSecondFactorStopped
	}
	if err := windows.GetOverlappedResult(h, o, &n, false); err != nil {
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) {
			return 0, nil
		}
		return 0, err
	}
	return n, nil
}

// pipeAsker reads who asks from the pipe's other side (its token, at the identification level the provider allows),
// after its request is read (Windows impersonates only then).
func pipeAsker(h windows.Handle) (secondfactor.Asker, error) {
	runtime.LockOSThread()
	if r, _, err := procImpersonateNamedPipeClient.Call(uintptr(h)); r == 0 {
		runtime.UnlockOSThread()
		return secondfactor.Asker{}, fmt.Errorf("second factor: who asks not read: %w", err)
	}
	var tok windows.Token
	terr := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)
	if err := windows.RevertToSelf(); err != nil {
		// The thread left as the asker: not given back to Go (the goroutine ends locked, its thread with it)
		if terr == nil {
			tok.Close()
		}
		return secondfactor.Asker{}, fmt.Errorf("%w: %v", errSecondFactorImpersonationBad, err)
	}
	runtime.UnlockOSThread()
	if terr != nil {
		return secondfactor.Asker{}, fmt.Errorf("second factor: the asker's token: %w", terr)
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return secondfactor.Asker{}, fmt.Errorf("second factor: the asker's account: %w", err)
	}
	return secondfactor.Asker{SID: u.User.Sid.String()}, nil
}

// ResolveAccount finds the local account a provider's request names, as Windows reads the name here
// (secondfactor.LocalName): its SID, a user's account of this computer's own, else an error.
func ResolveAccount(user, domain string) (secondfactor.Account, error) {
	netbios, err := windows.ComputerName()
	if err != nil {
		return secondfactor.Account{}, err
	}
	names := []string{netbios}
	if dns, err := computerNameEx(windows.ComputerNameDnsHostname); err == nil {
		names = append(names, dns)
	}
	if fq, err := computerNameEx(windows.ComputerNameDnsFullyQualified); err == nil {
		names = append(names, fq)
	}
	joined, err := joinedToDomain()
	if err != nil {
		return secondfactor.Account{}, err
	}
	name, ok := secondfactor.LocalName(user, domain, names, joined)
	if !ok {
		return secondfactor.Account{}, errors.New("second factor: not this computer's account")
	}
	sid, dom, kind, err := windows.LookupSID("", netbios+`\`+name)
	if err != nil {
		return secondfactor.Account{}, err
	}
	if kind != windows.SidTypeUser || !strings.EqualFold(dom, netbios) {
		return secondfactor.Account{}, errors.New("second factor: not a user's account of this computer")
	}
	return secondfactor.Account{SID: sid.String(), Local: true}, nil
}

func computerNameEx(kind uint32) (string, error) {
	var n uint32 = 256
	buf := make([]uint16, n)
	if err := windows.GetComputerNameEx(kind, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// joinedToDomain says whether the computer is joined to a domain (Active Directory's).
func joinedToDomain() (bool, error) {
	var name *uint16
	var kind uint32
	if err := windows.NetGetJoinInformation(nil, &name, &kind); err != nil {
		return false, err
	}
	windows.NetApiBufferFree((*byte)(unsafe.Pointer(name)))
	return kind == windows.NetSetupDomainName, nil
}
