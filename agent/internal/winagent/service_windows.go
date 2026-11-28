package winagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/lechup/wmanager/agent/internal/agent"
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

// Install puts the running program in its folder under Program Files (where only the administrators may change
// it) and installs the service to run it as SYSTEM, started now and at each boot, restarted after a failure.
func Install() error {
	dir, err := InstallDir()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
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
		stop(s)
	}
	if !strings.EqualFold(filepath.Clean(exe), filepath.Clean(dst)) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := copyFile(exe, dst); err != nil {
			return fmt.Errorf("putting the program in %s: %w", dir, err)
		}
	}
	cfg := mgr.Config{StartType: mgr.StartAutomatic, DisplayName: "wmanager agent",
		Description:  "Takes the company's signed state from its wmanager server and checks it (wmanager-agent).",
		ErrorControl: mgr.ErrorNormal}
	if s == nil {
		s, err = m.CreateService(ServiceName, dst, cfg, "service")
		if err != nil {
			return fmt.Errorf("installing the service: %w", err)
		}
	} else {
		cur, err := s.Config()
		if err != nil {
			return err
		}
		cur.BinaryPathName = `"` + dst + `" service`
		cur.StartType, cur.DisplayName, cur.Description = cfg.StartType, cfg.DisplayName, cfg.Description
		cur.ServiceStartName = "LocalSystem"
		if err := s.UpdateConfig(cur); err != nil {
			return fmt.Errorf("updating the service: %w", err)
		}
	}
	defer s.Close()
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: time.Minute}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 24*60*60); err != nil {
		return fmt.Errorf("the service's recovery: %w", err)
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("starting the service: %w", err)
	}
	return nil
}

// Uninstall stops and removes the service, and the program in Program Files (at the next restart when it runs).
func Uninstall() error {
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
	dst := filepath.Join(dir, ExeName)
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		// The program running is this one: Windows removes it at the next restart.
		p, _ := windows.UTF16PtrFromString(dst)
		if err := windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT); err != nil {
			return fmt.Errorf("removing %s: %w", dst, err)
		}
	}
	os.Remove(dir) // when empty
	return nil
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

// stop stops a service and waits up to 30 seconds for it.
func stop(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	for i := 0; err == nil && st.State != svc.Stopped && i < 60; i++ {
		time.Sleep(500 * time.Millisecond)
		st, err = s.Query()
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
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
	if err != nil {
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
	log.Info("started", "server", a.Identity.Server, "computer", a.Identity.Computer, "lists", len(a.Held.Lists),
		"serial", a.Held.Serial)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				log.Info("stopped")
				return false, 0
			}
		case <-done:
			log.Error("the agent ended")
			return true, 3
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
