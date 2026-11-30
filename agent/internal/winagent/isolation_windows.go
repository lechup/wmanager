package winagent

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// Isolating a computer is the payload's (lib\Isolation.ps1, run by the actions isolate and release); the agent only
// lifts it when an administrator at the computer asks (`wmanager-agent isolation off`: the server gone or not to be
// trusted), and before it removes itself (an agent gone would leave the computer cut off for good).

// Isolation is the payload's record of an isolation: when it began.
type Isolation struct {
	At       time.Time `json:"at"`
	Server   string    `json:"server"`
	RustDesk string    `json:"rustdesk"`
}

func payloadRoot() (string, error) {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", fmt.Errorf("ProgramData: %w", err)
	}
	return filepath.Join(pd, "wmanager"), nil
}

// Isolated is the computer's isolation, or nil when it isn't isolated.
func Isolated() (*Isolation, error) {
	root, err := payloadRoot()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(root, "state", "isolation.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	var i Isolation
	if err := json.Unmarshal(raw, &i); err != nil {
		return nil, fmt.Errorf("isolation.json: %w", err)
	}
	return &i, nil
}

// LiftIsolation lifts the computer's isolation, as the action release does: the firewall put back as it was. It runs
// the payload's lib\Isolation.ps1 (in ProgramData, which only administrators and SYSTEM may change), as the
// administrator who asked.
func LiftIsolation() error {
	root, err := payloadRoot()
	if err != nil {
		return err
	}
	lib := filepath.Join(root, "lib")
	if _, err := os.Stat(filepath.Join(lib, "Isolation.ps1")); err != nil {
		return fmt.Errorf("the payload has no lib\\Isolation.ps1: %w", err)
	}
	quote := func(p string) string { return "'" + strings.ReplaceAll(p, "'", "''") + "'" }
	script := "$ErrorActionPreference = 'Stop'; . " + quote(filepath.Join(lib, "Common.ps1")) + "; . " +
		quote(filepath.Join(lib, "Isolation.ps1")) + "; Disable-WmIsolation"
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	out, err := exec.Command(ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
