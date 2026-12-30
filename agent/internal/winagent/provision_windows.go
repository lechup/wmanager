package winagent

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// The installer's provisioning (stage 7a, docs/agent.md "Enrolling", architecture step 5): the payload's ZIP of the
// version the company's state names, which the service fetched and checked (agent.Copy.ReleaseZip), unpacked in the
// agent's own folder and its Provision.ps1 run in the same console; it copies itself into C:\ProgramData\wmanager,
// as it did from a USB drive.

// RunProvision runs the unpacked payload's Provision.ps1 in this console (its questions asked here), with the
// computer's name and the language given; its exit code.
func RunProvision(folder, name, lang string) (int, error) {
	script := filepath.Join(folder, "wmanager", "Provision.ps1")
	if _, err := os.Stat(script); err != nil {
		return 0, errors.New("the release's ZIP has no wmanager\\Provision.ps1")
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return 0, err
	}
	args := []string{"-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script}
	if name != "" {
		args = append(args, "-ComputerName", name)
	}
	if lang != "" {
		args = append(args, "-Lang", lang)
	}
	cmd := exec.Command(filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), args...)
	cmd.Env = powerShellEnv(os.Environ()) // the installer started from a PowerShell 7 window too
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return 0, err
}
