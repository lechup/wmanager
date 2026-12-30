//go:build unix

package e2e

import (
	"os/exec"
	"syscall"
)

// ownProcessGroup starts cmd in a process group of its own, which the terminal's Ctrl-C to the test's doesn't reach
func ownProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// interruptGroup sends SIGINT to the process group of pid (its leader), as the terminal's Ctrl-C does
func interruptGroup(pid int) error {
	return syscall.Kill(-pid, syscall.SIGINT)
}
