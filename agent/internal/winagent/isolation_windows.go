package winagent

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// Isolating a computer is the payload's (lib\Isolation.ps1, run by the action isolate); lifting it is the agent's
// (lift.ps1, built in): `wmanager-agent isolation off`, which the action release runs and an administrator at the
// computer can run when the server can't (gone, or not to be trusted), and `uninstall` first (an agent gone would
// leave the computer cut off for good).

// ErrRecordNotTrusted is a record of an isolation that isn't an administrator's (a person could have made the folder):
// not read, not acted on.
var ErrRecordNotTrusted = errors.New("the isolation's record isn't an administrator's (its folder or file): not trusted")

// Isolation is the payload's record of an isolation: when it began.
type Isolation struct {
	At       time.Time `json:"at"`
	Server   string    `json:"server"`
	RustDesk string    `json:"rustdesk"`
}

// recordFile is the payload's record, C:\ProgramData\wmanager\state\isolation.json, and the folders it is in.
func recordFile() (file string, folders []string, err error) {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", nil, fmt.Errorf("ProgramData: %w", err)
	}
	root := filepath.Join(pd, "wmanager")
	return filepath.Join(root, "state", "isolation.json"), []string{root, filepath.Join(root, "state")}, nil
}

// trustedRecord checks the record, and the folders it is in, are an administrator's: none a link, owned by SYSTEM or
// the administrators, nobody else may change them. Others may read them: the payload's folder lets users read it (its
// scripts run as the person signed in too).
func trustedRecord(file string, folders []string) error {
	for _, p := range append(folders, file) {
		err := notLink(p)
		if err == nil {
			err = ownedByAdmins(p, false)
		}
		if err == nil {
			err = othersCantChange(p)
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRecordNotTrusted, err)
		}
	}
	return nil
}

// Isolated is the computer's isolation, or nil when it isn't isolated (ErrRecordNotTrusted for a record that isn't
// an administrator's).
func Isolated() (*Isolation, error) {
	file, folders, err := recordFile()
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := trustedRecord(file, folders); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var i Isolation
	if err := json.Unmarshal(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), &i); err != nil {
		return nil, fmt.Errorf("isolation.json: %w", err)
	}
	return &i, nil
}

// Lift results.
const (
	Lifted   = "lifted"   // the firewall as the record says it was
	Defaults = "defaults" // isolation's rules without a record: the profiles as Windows has them
	NotThere = "none"     // nothing to lift
)

// LiftIsolation lifts the computer's isolation (Lifted, Defaults or NotThere), with the script built in, as the
// administrator (or SYSTEM) who asked. A record that isn't an administrator's isn't read (nor removed): isolation's
// rules are removed and the profiles set as Windows has them, as without one.
func LiftIsolation() (string, error) {
	file, folders, err := recordFile()
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(file); err == nil {
		if trustedRecord(file, folders) != nil {
			file = ""
		}
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	u := utf16.Encode([]rune(liftCommand(file)))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	ps := filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`)
	cmd := exec.Command(ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.Env = powerShellEnv(os.Environ())
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(errOut.String()+out.String()))
	}
	switch r := strings.TrimSpace(out.String()); r {
	case Lifted, Defaults, NotThere:
		return r, nil
	default:
		return "", fmt.Errorf("lifting said %q: %s", r, strings.TrimSpace(errOut.String()))
	}
}
