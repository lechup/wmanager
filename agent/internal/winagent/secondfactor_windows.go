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

// The second factor's pipes (v1.5, part 45b; docs/agent.md "The second factor at the sign-in"), SYSTEM's, their first
// instances made by the agent (FILE_FLAG_FIRST_PIPE_INSTANCE), their names under the prefix only the administrators can
// make pipes in (secondfactor.PipeSystem), and no one from the network reaching them. The sign-in's is SYSTEM's alone
// (LogonUI, consent.exe), so no signed-in account's program can keep it busy; the programs' prompts' is read and written
// by the signed-in accounts too (a prompt runs the provider as its account) but no instance of it made by them
// (0x12019b: read and write without FILE_CREATE_PIPE_INSTANCE). The provider opens them for identification only: the
// agent reads who asks, and can't act as them. (Variables for the tests, run as an administrator, who can't make SYSTEM
// an owner.)
var (
	secondFactorSystemSDDL   = "O:SYD:P(A;;GA;;;SY)"
	secondFactorProgramsSDDL = "O:SYD:P(A;;GA;;;SY)(A;;0x12019b;;;AU)"
)

// The bounds of one ask: its line within secondFactorLineTime of its connection (the provider writes it at once), the
// whole ask, its answer read, within secondFactorAskTime; secondFactorInstances asks served at once on each pipe, each
// instance there as long as the agent serves (another asker waits for one). Variables for the tests.
var (
	secondFactorLineTime  = 2 * time.Second
	secondFactorAskTime   = 10 * time.Second
	secondFactorInstances = 8
)

var (
	modAdvapi32                     = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonateNamedPipeClient  = modAdvapi32.NewProc("ImpersonateNamedPipeClient")
	errSecondFactorStopped          = errors.New("second factor: the pipe stopped")
	errSecondFactorPipeTaken        = errors.New("second factor: the pipe's name is taken: another program answers for it")
	errSecondFactorAskTookTooLong   = errors.New("second factor: the ask took longer than its time")
	errSecondFactorRequestTooLong   = errors.New("second factor: a request longer than a line")
	errSecondFactorImpersonationBad = errors.New("second factor: the asker's token not left")
	errSecondFactorNotSystem        = errors.New("second factor: the sign-in's pipe asked by an account not SYSTEM")
	errSecondFactorLeft             = errors.New("second factor: the asker left before a line")
	errSecondFactorNoLine           = errors.New("second factor: no line within its time")
)

// ServeSecondFactor serves the provider's pipes until ctx ends, each request answered by check with who asks (their
// token's user). Each pipe's instances are made at its start and kept, each serving one ask after another, so no one
// else makes the pipe between two asks, and no ask, however it ends, stops the others. A name already taken (an
// administrator's program, or another agent) is an error, and nothing is served.
func ServeSecondFactor(ctx context.Context, check func(secondfactor.Asker, []byte) []byte, log *slog.Logger) error {
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(stop)
	var instances []windows.Handle
	var system []bool
	closeAll := func() {
		for _, h := range instances {
			windows.CloseHandle(h)
		}
	}
	for _, p := range []struct {
		name, sddl string
		system     bool
	}{{secondfactor.PipeSystem, secondFactorSystemSDDL, true}, {secondfactor.PipePrograms, secondFactorProgramsSDDL, false}} {
		sd, err := windows.SecurityDescriptorFromString(p.sddl)
		if err != nil {
			closeAll()
			return err
		}
		sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		name, _ := windows.UTF16PtrFromString(p.name)
		for i := range secondFactorInstances {
			flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
			if i == 0 {
				flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
			}
			h, err := windows.CreateNamedPipe(name, flags,
				windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
				uint32(secondFactorInstances), 4096, 4096, 0, sa)
			if err != nil {
				closeAll()
				if i == 0 && (errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY)) {
					return fmt.Errorf("%w: %s (%v)", errSecondFactorPipeTaken, p.name, err)
				}
				return fmt.Errorf("second factor: the pipe %s: %w", p.name, err)
			}
			instances = append(instances, h)
			system = append(system, p.system)
		}
	}
	warned := &warnBound{}
	var wg sync.WaitGroup
	for i, h := range instances {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer windows.CloseHandle(h)
			for {
				err := pipeConnect(h, stop)
				if errors.Is(err, errSecondFactorStopped) {
					return
				}
				if err == nil {
					err = serveSecondFactor(h, stop, system[i], check)
				}
				// Whatever the ask did (it left before its line, never read its answer, or wasn't SYSTEM on the
				// sign-in's pipe), its instance is made ready for the next
				windows.DisconnectNamedPipe(h)
				switch {
				case errors.Is(err, errSecondFactorStopped):
					return
				case errors.Is(err, errSecondFactorImpersonationBad):
					// This thread still the asker's: the goroutine ends locked to it, so Go ends the thread, and
					// the instance is closed (the others keep the name)
					log.Error("second factor: an ask not answered, its instance ended", "err", err)
					return
				case errors.Is(err, windows.ERROR_NO_DATA), errors.Is(err, errSecondFactorLeft),
					errors.Is(err, errSecondFactorNoLine):
					// An asker that left or said nothing: any program of a signed-in account can do it at will,
					// so not a warning each time
					log.Debug("second factor: an ask ended before its line", "err", err)
				case err != nil:
					// At most secondFactorWarns a minute over both pipes: a program of a signed-in account can
					// make these at will too (too long a line, an anonymous connection)
					switch warn, past := warned.take(time.Now()); {
					case warn:
						log.Warn("second factor: an ask not answered", "err", err)
					case past:
						log.Warn("second factor: more asks not answered this minute, not warned of", "err", err)
					default:
						log.Debug("second factor: an ask not answered", "err", err)
					}
					time.Sleep(50 * time.Millisecond) // no loop at full speed on an error that stays
				}
			}
		}()
	}
	<-ctx.Done()
	windows.SetEvent(stop)
	wg.Wait()
	return nil
}

// secondFactorWarns is how many asks not answered are warned of a minute, the first past them telling so.
const secondFactorWarns = 20

// warnBound counts the warnings of a minute.
type warnBound struct {
	mu     sync.Mutex
	minute int64
	n      int
}

// take tells whether one more warning is logged this minute, and whether it is the first past the bound.
func (w *warnBound) take(now time.Time) (warn, past bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if m := now.Unix() / 60; m != w.minute {
		w.minute, w.n = m, 0
	}
	w.n++
	return w.n <= secondFactorWarns, w.n == secondFactorWarns+1
}

// serveSecondFactor reads one request within secondFactorLineTime, finds who asks (SYSTEM alone on the sign-in's pipe)
// and writes the answer, then waits for the asker to close its end, so its answer isn't lost with the instance made
// ready again: all within secondFactorAskTime. Nothing waits without a bound.
func serveSecondFactor(h, stop windows.Handle, system bool, check func(secondfactor.Asker, []byte) []byte) error {
	start := time.Now()
	lineBy, deadline := start.Add(secondFactorLineTime), start.Add(secondFactorAskTime)
	var line []byte
	buf := make([]byte, 512)
	for !bytes.HasSuffix(line, []byte("\n")) {
		if len(line) > secondfactor.MaxRequest {
			return errSecondFactorRequestTooLong
		}
		n, err := pipeIO(h, stop, lineBy, func(o *windows.Overlapped) error {
			return windows.ReadFile(h, buf, nil, o)
		})
		if errors.Is(err, errSecondFactorAskTookTooLong) {
			return errSecondFactorNoLine
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return errSecondFactorLeft
		}
		line = append(line, buf[:n]...)
	}
	asker, err := pipeAsker(h)
	if err != nil {
		return err
	}
	if system && !asker.System() {
		return errSecondFactorNotSystem
	}
	reply := check(asker, line)
	clear(line)
	if _, err := pipeIO(h, stop, deadline, func(o *windows.Overlapped) error {
		return windows.WriteFile(h, reply, nil, o)
	}); err != nil {
		return err
	}
	// The asker reads its answer and closes: the end of a read (what more it writes is left unread); one that doesn't
	// within the ask's time loses its answer
	for {
		n, err := pipeIO(h, stop, deadline, func(o *windows.Overlapped) error {
			return windows.ReadFile(h, buf, nil, o)
		})
		if errors.Is(err, errSecondFactorAskTookTooLong) {
			return nil
		}
		if err != nil || n == 0 {
			return err
		}
	}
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
		// The thread left as the asker: not given back to Go (its goroutine ends, locked to it, and Go ends the thread)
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
