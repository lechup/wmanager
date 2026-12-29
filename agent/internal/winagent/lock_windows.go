package winagent

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The agent's locks, and the one it shares with the payload, are files in the agent's folder
// (C:\ProgramData\wmanager\state\agent), each held open sharing nothing for as long as it is held: closing the handle
// lets it go, as does the end of the process holding it. Only SYSTEM and the administrators may open anything in that
// folder (the agent makes it so, and checks it and all in it at each start: CheckFolder), so nobody else can hold one
// to keep the agent or the payload out. A named mutex in Global\, as the locks were before, could be made first by any
// user and held for as long as they liked (found in the review of 2026-12-29).

// RunLockFile is the lock a run of the payload takes (Enter-WmLock, lib/Common.ps1): the agent takes it to swap the
// verified copy, so that no run reads a copy half replaced.
const RunLockFile = "run.lock"

// lockSDDL is a lock file's security as it is made, by the agent or the payload: owned by the administrators (made by
// an administrator's run at the console it would be that person's, which the folder's check refuses), SYSTEM's and
// theirs only.
const lockSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"

// lockRetry is how often a lock another holds is tried again while it is waited for.
const lockRetry = 200 * time.Millisecond

// SwapWait is how long the agent waits for a run of the payload to end before it swaps the copy; it tries again
// later otherwise.
const SwapWait = 2 * time.Minute

// ErrRunning is a run of the payload that holds the lock for longer than SwapWait.
var ErrRunning = errors.New("a run of wmanager's scripts holds the lock")

// RunLock takes the payload's lock, waiting SwapWait for it, and returns its release.
func RunLock() (func(), error) {
	dir, err := Folder()
	if err != nil {
		return nil, err
	}
	return fileLock(filepath.Join(dir, RunLockFile), SwapWait, "the payload's lock", ErrRunning)
}

// BIOSLockFile is the lock of the agent's copy of the computer's own BIOS password (v1.4, part 33c-2), which the
// service and the command wmanager-agent bios-password both change: not the payload's, which an item holds while it
// runs the command.
const BIOSLockFile = "bios-password.lock"

// ErrBIOSBusy is the BIOS password's lock held for longer than the wait.
var ErrBIOSBusy = errors.New("the BIOS password is being changed by another of the agent's processes")

// BIOSLock takes the BIOS password's lock, waiting at most wait, and returns its release (agent.Agent.LockBIOS).
func BIOSLock(wait time.Duration) (func(), error) {
	dir, err := Folder()
	if err != nil {
		return nil, err
	}
	return fileLock(filepath.Join(dir, BIOSLockFile), wait, "the BIOS password's lock", ErrBIOSBusy)
}

// BIOSUpdateLockFile is the lock of the BIOS update's folder (v1.4, part 33d-1), which the commands wmanager-agent
// bios-update fetch and clear change.
const BIOSUpdateLockFile = "bios-update.lock"

// ErrBIOSUpdateBusy is the BIOS update's lock held for longer than the wait.
var ErrBIOSUpdateBusy = errors.New("the BIOS update is busy in another of the agent's processes (fetched or installed)")

// BIOSUpdateLock takes the BIOS update's lock, waiting at most wait, and returns its release (agent.Agent.LockBIOSUpdate).
func BIOSUpdateLock(wait time.Duration) (func(), error) {
	dir, err := Folder()
	if err != nil {
		return nil, err
	}
	return fileLock(filepath.Join(dir, BIOSUpdateLockFile), wait, "the BIOS update's lock", ErrBIOSUpdateBusy)
}

// The payload's own locks, in the same folder (Enter-WmFileLock, lib/Common.ps1): its event scripts' and its items'
// that change the BIOS.
const (
	EventsLockFile   = "events.lock"
	BIOSItemLockFile = "bios-password-item.lock"
)

// lockFiles are all the locks in the agent's folder.
var lockFiles = []string{RunLockFile, EventsLockFile, BIOSItemLockFile, BIOSLockFile, BIOSUpdateLockFile}

// WaitLocks waits up to d until none of the locks in the agent's folder dir is held (a run of the payload, an event
// script, an item changing the BIOS, a command of the agent's own); whether none is.
func WaitLocks(dir string, d time.Duration) bool {
	for end := time.Now().Add(d); ; time.Sleep(lockRetry) {
		held := false
		for _, f := range lockFiles {
			if lockHeld(filepath.Join(dir, f)) {
				held = true
				break
			}
		}
		if !held {
			return true
		}
		if !time.Now().Before(end) {
			return false
		}
	}
}

// How long a removal of the agent's folder is tried again while a file in it is still held: a lock taken again a
// moment after the wait (a task that started just then), a process's files let go a moment after it ended.
var (
	removeTries = 10
	removeRetry = 500 * time.Millisecond
)

// RemoveAgentFolder removes the agent's folder dir (wmanager-agent uninstall) once nothing holds a lock in it: what
// does is waited for up to wait (an event script may run for long, its task stopped before), so that the folder isn't
// left half removed around a lock file held; the removal is tried again a few seconds while a file in it is held.
func RemoveAgentFolder(dir string, wait time.Duration) error {
	free := WaitLocks(dir, wait)
	var err error
	for i := range removeTries {
		if err = RemoveFolder(dir); err == nil {
			return nil
		}
		if i < removeTries-1 {
			time.Sleep(removeRetry)
		}
	}
	if !free {
		return fmt.Errorf("a lock in the agent's folder was still held after %v: %w", wait, err)
	}
	return err
}

// fileLock takes the lock file at path, made with lockSDDL when it isn't there, waiting at most wait while another
// holds it (busy after), and returns its release. A link there is opened as itself, never followed.
func fileLock(path string, wait time.Duration, what string, busy error) (func(), error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(lockSDDL)
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	end := time.Now().Add(wait)
	for {
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, sa, windows.OPEN_ALWAYS,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			return func() { windows.CloseHandle(h) }, nil
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		left := time.Until(end)
		if left <= 0 {
			return nil, busy
		}
		time.Sleep(min(lockRetry, left))
	}
}

// lockHeld says whether another holds the lock file at path now. Opening it holds it for that moment: one taking it
// meanwhile tries again (fileLock, Enter-WmLock). None there, or any failure but its being held, is no holder: only
// SYSTEM and the administrators could hold it, so a lock that can't be told is never taken for a run that never ends.
func lockHeld(path string) bool {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return errors.Is(err, windows.ERROR_SHARING_VIOLATION)
	}
	windows.CloseHandle(h)
	return false
}
