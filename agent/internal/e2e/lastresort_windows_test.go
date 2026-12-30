//go:build windows

package e2e

import (
	"errors"
	"os/exec"
	"syscall"
)

// ownProcessGroup starts cmd in a process group of its own, which the console's Ctrl-C to the test's doesn't reach
func ownProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

// interruptGroup isn't needed on Windows: TestLastResort's signal case is skipped there
func interruptGroup(int) error {
	return errors.New("not on Windows")
}
