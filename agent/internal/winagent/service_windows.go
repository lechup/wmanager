package winagent

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/internal/certtag"
	"github.com/lechup/wmanager/internal/show"
)

// ServiceName is the agent's service.
const ServiceName = "wmanager"

// ExeName is the agent's program in its folder under Program Files.
const ExeName = "wmanager-agent.exe"

// InstallDir is C:\Program Files\wmanager.
func InstallDir() (string, error) {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", fmt.Errorf("Program Files: %w", err)
	}
	return filepath.Join(pf, "wmanager"), nil
}

var procNtAreMappedFilesTheSame = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtAreMappedFilesTheSame")

// HoldSelf opens the running program's file at the start so that no one can change, rename or delete it while it
// is open, and checks it is the very file the process runs (Windows compares the file behind the image's mapping
// and a mapping of the held file, whatever their names): the program put under Program Files is copied from it,
// not from its path, where a user's program could put another file while the person types or as the program
// starts (the exe is often run from a folder its user can write).
func HoldSelf() (*os.File, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("opening the program's file: %w", err)
	}
	f := os.NewFile(uintptr(h), exe)
	if err := isRunningImage(h); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// isRunningImage checks the file is the one this process's image is mapped from.
func isRunningImage(h windows.Handle) error {
	mapping, err := windows.CreateFileMapping(h, nil, windows.PAGE_READONLY, 0, 0, nil)
	if err != nil {
		return fmt.Errorf("the program's file: %w", err)
	}
	defer windows.CloseHandle(mapping)
	view, err := windows.MapViewOfFile(mapping, windows.FILE_MAP_READ, 0, 0, 4096)
	if err != nil {
		return fmt.Errorf("the program's file: %w", err)
	}
	defer windows.UnmapViewOfFile(view)
	var image windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &image); err != nil {
		return fmt.Errorf("the program's image: %w", err)
	}
	if r, _, _ := procNtAreMappedFilesTheSame.Call(uintptr(image), view); r != 0 {
		return fmt.Errorf("the program's file is not the one running (status %#x): another was put in its place", uint32(r))
	}
	return nil
}

// Install puts the running program (self, from HoldSelf) in its folder under Program Files, where only the
// administrators may change it, and installs the service to run it as SYSTEM, started now and at each boot,
// restarted after a failure. A service of the name that runs another program is refused, not taken over.
func Install(self *os.File) error {
	dir, err := InstallDir()
	if err != nil {
		return err
	}
	dst := filepath.Join(dir, ExeName)
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("the service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err == nil {
		cur, err := s.Config()
		if err != nil {
			s.Close()
			return err
		}
		if !strings.HasPrefix(strings.ToLower(cur.BinaryPathName), `"`+strings.ToLower(dst)+`"`) {
			s.Close()
			return fmt.Errorf("a service named %s is there that doesn't run %s (%s): remove it first", ServiceName,
				dst, cur.BinaryPathName)
		}
		stop(s)
	} else {
		s = nil
	}
	if !strings.EqualFold(filepath.Clean(self.Name()), filepath.Clean(dst)) {
		if _, err := mkdirSecured(dir, programSDDL); err != nil {
			return err
		}
		if err := notLink(dir); err != nil {
			return err
		}
		if err := copyFrom(self, dst); err != nil {
			return fmt.Errorf("putting the program in %s: %w", dir, err)
		}
	}
	// SidType: the service's own SID in its token, which an isolated computer's firewall lets out (a copy of the
	// program started otherwise has none: lib\Isolation.ps1)
	cfg := mgr.Config{StartType: mgr.StartAutomatic, DisplayName: "wmanager agent",
		Description:  "Takes the company's signed state from its wmanager server and checks it (wmanager-agent).",
		ErrorControl: mgr.ErrorNormal, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED}
	if s == nil {
		s, err = m.CreateService(ServiceName, dst, cfg, "service")
		if err != nil {
			return fmt.Errorf("installing the service: %w", err)
		}
	} else {
		cur, err := s.Config()
		if err != nil {
			s.Close()
			return err
		}
		cur.BinaryPathName = `"` + dst + `" service`
		cur.StartType, cur.DisplayName, cur.Description = cfg.StartType, cfg.DisplayName, cfg.Description
		cur.ServiceStartName, cur.ServiceType, cur.ErrorControl = "LocalSystem", windows.SERVICE_WIN32_OWN_PROCESS, cfg.ErrorControl
		cur.Dependencies, cur.DelayedAutoStart, cur.SidType = nil, false, cfg.SidType
		if err := s.UpdateConfig(cur); err != nil {
			s.Close()
			return fmt.Errorf("updating the service: %w", err)
		}
	}
	defer s.Close()
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: time.Minute}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 24*60*60); err != nil {
		return fmt.Errorf("the service's recovery: %w", err)
	}
	// Also when the agent ends on its own (a TPM not ready at boot, a file held by an antivirus), not only a crash
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("the service's recovery: %w", err)
	}
	// Where the service says why it can't start, before its folder is trusted for its log
	if err := eventlog.InstallAsEventCreate(ServiceName, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil &&
		!strings.Contains(err.Error(), "exists") {
		return fmt.Errorf("the service's event log source: %w", err)
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("starting the service: %w", err)
	}
	return nil
}

// Uninstall stops and removes the service, and the program in Program Files (at the next restart when it runs).
func Uninstall() error {
	removeRollback() // an update under way: its task goes with the service
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("the service manager: %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(ServiceName); err == nil {
		stop(s)
		err := s.Delete()
		s.Close()
		if err != nil {
			return fmt.Errorf("removing the service: %w", err)
		}
	}
	dir, err := InstallDir()
	if err != nil {
		return err
	}
	eventlog.Remove(ServiceName)
	dst := filepath.Join(dir, ExeName)
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		// The program running is this one: put aside under a name of its own, which Windows removes at the next
		// restart (an enrollment before it puts the new program where this one was)
		aside := fmt.Sprintf("%s.%d.removed", dst, time.Now().UnixNano())
		if err := os.Rename(dst, aside); err != nil {
			return fmt.Errorf("removing %s: %w", dst, err)
		}
		p, _ := windows.UTF16PtrFromString(aside)
		if err := windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT); err != nil {
			return fmt.Errorf("removing %s at the next restart: %w", aside, err)
		}
		// The folder after it, then (Windows removes an empty folder so; one with anything else in it stays)
		d, _ := windows.UTF16PtrFromString(dir)
		windows.MoveFileEx(d, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
	os.Remove(dir) // when empty
	return nil
}

// RecordUninstall writes the uninstall's end in Windows' Application log, under the service's source (v1.3, 26c,
// decided 2026-12-15): run by a task, it has nobody else to tell. The source, gone with the service, is made again
// for it and removed after (the entry stays, its text shown as its data); kept while the service is there. Notes are
// added to the text.
func RecordUninstall(failed error, notes ...string) {
	if err := eventlog.InstallAsEventCreate(ServiceName, eventlog.Error|eventlog.Info); err != nil &&
		!strings.Contains(err.Error(), "exists") {
		return
	}
	note := ""
	for _, n := range notes {
		note += "; " + n
	}
	if el, err := eventlog.Open(ServiceName); err == nil {
		if failed != nil {
			el.Error(2, "wmanager-agent uninstall: not all of wmanager was removed: "+show.Clip(failed.Error(), 8000)+note)
		} else {
			el.Info(1, "wmanager-agent uninstall: wmanager was removed from this computer"+note)
		}
		el.Close()
	}
	if ServiceState() == "not installed" {
		eventlog.Remove(ServiceName)
	}
}

// ServiceState is the service's state: "running", "stopped", ..., or "not installed".
func ServiceState() string {
	m, err := mgr.Connect()
	if err != nil {
		return "unknown (" + err.Error() + ")"
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return "not installed"
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return "unknown (" + err.Error() + ")"
	}
	switch st.State {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	}
	return fmt.Sprintf("state %d", st.State)
}

// stop stops a service and waits for it: 30 seconds, or as long as it says its stop goes on (a BIOS update's install
// ending first, its checkpoints counting), at most that install's time and a few minutes.
func stop(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	end, last, moved := time.Now().Add(agent.BIOSInstallWait+3*time.Minute), st.CheckPoint, time.Now()
	for err == nil && st.State != svc.Stopped && time.Now().Before(end) && time.Since(moved) < 30*time.Second {
		time.Sleep(500 * time.Millisecond)
		if st, err = s.Query(); st.CheckPoint != last {
			last, moved = st.CheckPoint, time.Now()
		}
	}
}

// programSDDL is the security of the program's folder under Program Files when the agent makes it: owned by the
// administrators, written by SYSTEM and them only, read and run by the users.
const programSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"

// copyFrom copies the program from its held file to dst, whole or not at all, without its tag: the tag carries an
// enrollment token, and Program Files is readable by every user of the computer. The signature stays as it was (the
// tag is outside it).
func copyFrom(in *os.File, dst string) error {
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	if fi.Size() > 256<<20 {
		return errors.New("the program's file is too large")
	}
	pe := make([]byte, fi.Size())
	if _, err := in.ReadAt(pe, 0); err != nil {
		return err
	}
	plain, err := certtag.Untag(pe)
	if errors.Is(err, certtag.ErrUnsigned) {
		plain, err = pe, nil // a program built and not signed carries no tag
	}
	if err != nil {
		return fmt.Errorf("the program without its tag: %w", err)
	}
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := out.Write(plain); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// RunService runs the agent as the service, until Windows stops it.
func RunService() error { return svc.Run(ServiceName, &handler{}) }

type handler struct{}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	dir, err := Folder()
	if err == nil {
		err = CheckFolder(dir) // before anything is written there, the log too
	}
	if err != nil {
		if el, eerr := eventlog.Open(ServiceName); eerr == nil {
			el.Error(1, "wmanager-agent can't start: its folder: "+err.Error())
			el.Close()
		}
		return true, 1
	}
	logf := &LogFile{Path: filepath.Join(dir, "agent.log")}
	defer logf.Close()
	log := slog.New(slog.NewJSONHandler(logf, nil))
	a, err := LoadAgent(dir)
	if err != nil {
		log.Error("the agent can't start", "err", err)
		return true, 2
	}
	a.Log = log
	if a.Managed, err = ManagedFolder(); err != nil {
		log.Error("the agent can't start", "err", err)
		return true, 2
	}
	a.MakeDir = EnsureFolder                     // made SYSTEM's and the administrators' only, what is in it inheriting that
	a.SwapLock = RunLock                         // not swapped under a run of the payload
	a.Protect, a.Unprotect = Protect, Unprotect  // the secrets' values, SYSTEM's
	if a.Outbox, err = LogOutbox(); err != nil { // the payload's lines, given the server
		log.Warn("no outbox of the payload's lines", "err", err)
	}
	if a.Inventory, err = InventoryFile(); err != nil { // the payload's daily inventory, given the server
		log.Warn("no inventory file", "err", err)
	}
	a.Runner = &JobRunner{Dir: a.Dir}   // the signed jobs
	a.ReadBitLocker = ReadBitLockerKeys // the recovery keys of its fixed drives, given the server (v1.2)
	a.LockBIOS = BIOSLock               // the kept BIOS password, which the command changes too (v1.4)
	a.Lost = LostSteps{Dir: a.Dir}      // a lost computer's lock, wipe, found (v1.2): marks asked for, acted on
	a.ReadEvents = ReadSecurityEvents   // the security events of its logs, given the server (v1.2)
	a.ActivityDir = ActivityDir(dir)    // the statistics' days the gathering keeps, given the server (v1.5)
	a.ReadAdapters = ReadAdapters       // its network adapters, in the inventory and the poll's networks (v1.4)
	a.OnMains = OnMains                 // its power, with the poll's networks (v1.4)
	a.BIOSPower = BIOSPower             // its power for a BIOS update (v1.4)
	a.Isolated = func() (bool, error) { // an isolated computer tells no network (v1.4)
		i, err := Isolated()
		return i != nil, err
	}
	a.Discover = Discover // a signed network's discovery, as the poll hands it (v1.4)
	a.Check = Check       // a signed network's watched devices checked, as the poll hands them (v1.4)
	a.MeasureLink = Link  // and its internet link measured with them (v1.4, part 38c)
	// The BIOS updates its maker's catalog lists, in the inventory (v1.4, part 33a); the job bios-update's, installed at
	// the restart (part 33d-2)
	a.ReadComputer, a.Unpack = ReadComputer, UnpackCabinet
	a.LockBIOSUpdate, a.RunBIOSInstall, a.BootedAt = BIOSUpdateLock, BIOSInstaller(a.Dir), BootedAt
	a.MarkBoot, a.BootMarked = MarkBoot, BootMarked
	a.ActOnMark = a.ActLost
	// The statistics' notice at the sign-in, and the gathering it starts 14 days after an employee's sign-in past it
	// (v1.5, part 44e-3)
	a.Legal, a.SignIns = LegalNotice{}, EmployeeSignIns
	a.OnGathering = func() { CueSources(); CueSessions() }
	// The computer's sealing key in its TPM, its public part given the server signed (v1.5, part 45a-3)
	a.SealKey = func() ([]byte, bool, string, error) {
		k, made, replaced, err := SealKey()
		if errors.Is(err, ErrSealKeyMadeWrong) { // not made again each 10 minutes
			err = fmt.Errorf("%w: %v", agent.ErrSealKeyLasting, err)
		}
		if err != nil {
			return nil, false, "", err
		}
		defer k.Close()
		der, err := x509.MarshalPKIXPublicKey(k.Public())
		return der, made, replaced, err
	}
	// Its own updates (stage 6c): a new program checks itself first; one that fails is put back, and Windows starts
	// the service again, the old one
	if a.SelfHash, err = SelfHash(); err != nil {
		log.Warn("the program's own hash: it doesn't update itself", "err", err)
	} else {
		a.SelfUpdate = SelfUpdate
	}
	if CheckUpdate(a, log) {
		return true, 4
	}
	log.Info("started", "server", a.Identity.Server, "computer", a.Identity.Computer, "lists", len(a.Held.Lists),
		"serial", a.Held.Serial, "program", a.SelfHash)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The restart in the maintenance window, after the notice (v1.1, requirement 34)
	notice := &Notice{Dir: a.Dir}
	restarter := &agent.Restarter{Dir: a.Dir, Now: time.Now, Maintenance: a.Maintenance, Needed: RestartNeeded,
		Busy: func() bool { return PayloadRunning() || a.JobsRunning() }, SignedIn: SignedInPerson, Show: notice.Show,
		Alive: notice.Alive, Choice: notice.Choice, EndNotice: notice.End, Restart: Restart, Log: log,
		BIOS: a.BIOSWaiting, Flash: func() agent.BIOSFlash { return a.FlashBIOS(ctx) }, FlashRestart: a.BIOSRestartStarted,
		BIOSOffMains: a.BIOSOffMains}
	restarted := make(chan struct{}) // the restart's step under way ended
	go func() { restarter.Run(ctx); close(restarted) }()
	// The statistics' gathering runs while the agent runs, the state turning it on and off (Gathering); its print log's
	// clears noted before the security events are read, which would take them for another's (v1.5, part 44e-3)
	activityDone := make(chan struct{})
	if helper, err := os.Executable(); err != nil {
		log.Error("the statistics aren't gathered: the agent's program not found", "err", err)
		close(activityDone)
	} else {
		NoteSourcesClears(ActivityDir(dir), log)
		act := &Activity{Dir: ActivityDir(dir), Helper: helper, Log: log, Gathering: a.Gathering,
			Notice: a.NoticeToShow, NoticeOK: a.NoticeOK}
		go func() {
			defer close(activityDone)
			if err := act.Run(ctx); err != nil {
				log.Error("the statistics aren't gathered", "err", err)
			}
		}()
	}
	defer func() { // its helpers ended and its days kept, the service ending otherwise than by a stop
		cancel()
		select {
		case <-activityDone:
		case <-time.After(20 * time.Second):
		}
	}()
	done := make(chan struct{})
	var runErr error
	go func() { runErr = a.Run(ctx); close(done) }()
	// The sessions' notices: a cue for the statistics' gathering to read the sessions again (v1.5, part 44a; Activity,
	// which the service runs while the agent runs, part 44e-3)
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.SessionChange:
				CueSessions()
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				// Windows' controls taken meanwhile (its sessions' notices among them), as the channel holds none
				waitStopping(req, status, done, 20*time.Second)
				waitStopping(req, status, activityDone, 20*time.Second)
				// The restart's step under way ends first: a BIOS update's install in it (its job object would end it with
				// the agent, half done) and the restart after it; at a shutdown Windows doesn't wait that long
				if a.BIOSInstalling() {
					log.Info("stopping once the BIOS update's install ends")
				}
				waitStopping(req, status, restarted, agent.BIOSInstallWait+2*time.Minute)
				log.Info("stopped")
				return false, 0
			}
		case <-done:
			if errors.Is(runErr, agent.ErrUpdated) { // ended for Windows to start it again (its recovery): the new program
				log.Info("the agent's program is replaced: Windows starts the service again")
				return true, 5
			}
			log.Error("the agent ended")
			return true, 3
		}
	}
}

// waitStopping waits for done, at most limit, telling Windows the stop goes on (and answering its questions) meanwhile.
func waitStopping(req <-chan svc.ChangeRequest, status chan<- svc.Status, done <-chan struct{}, limit time.Duration) {
	const every = 5 * time.Second
	pending := svc.Status{State: svc.StopPending, WaitHint: uint32(3 * every / time.Millisecond)}
	end := time.After(limit)
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-end:
			return
		case c := <-req:
			if c.Cmd == svc.Interrogate {
				status <- pending
			}
		case <-tick.C:
			pending.CheckPoint++
			status <- pending
		}
	}
}

// LoadAgent loads the agent from its folder, the folder checked first, with the key its identity names.
func LoadAgent(dir string) (*agent.Agent, error) {
	if err := CheckFolder(dir); err != nil {
		return nil, err
	}
	id, err := agent.ReadIdentity(dir)
	if err != nil {
		return nil, err
	}
	k, err := OpenKey(id.KeyStore)
	if err != nil {
		return nil, fmt.Errorf("the computer's key: %w", err)
	}
	return agent.Load(dir, k)
}

// LogFile is a log that keeps its last 10 MB and the 10 MB before them (agent.log, agent.log.1).
type LogFile struct {
	Path string
	mu   sync.Mutex
	f    *os.File
	size int64
}

// MaxLog is a log file's size before it is put aside.
const MaxLog = 10 << 20

func (l *LogFile) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil && l.size+int64(len(b)) > MaxLog {
		l.f.Close()
		l.f = nil
		os.Rename(l.Path, l.Path+".1")
	}
	if l.f == nil {
		f, err := os.OpenFile(l.Path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return 0, err
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return 0, err
		}
		l.f, l.size = f, st.Size()
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	return n, err
}

// Close closes the log.
func (l *LogFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
