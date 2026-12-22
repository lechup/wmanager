package winagent

import (
	"errors"
	"fmt"
	"runtime"
	"time"

	"golang.org/x/sys/windows"
)

// RunMutex is the lock today's payload takes for a run (Enter-WmLock, lib/Common.ps1): the agent takes it to swap
// the verified copy, so that no run reads a copy half replaced.
const RunMutex = `Global\wmanager-run`

// SwapWait is how long the agent waits for a run of the payload to end before it swaps the copy; it tries again
// later otherwise.
const SwapWait = 2 * time.Minute

// ErrRunning is a run of the payload that holds the lock for longer than SwapWait.
var ErrRunning = errors.New("a run of wmanager's scripts holds the lock")

// RunLock takes the payload's lock, waiting SwapWait for it, and returns its release. A Windows mutex is its
// thread's: the goroutine keeps its thread until it is released.
func RunLock() (func(), error) {
	return namedLock(RunMutex, SwapWait, "the payload's lock", ErrRunning)
}

// BIOSMutex is the lock of the agent's copy of the computer's own BIOS password (v1.4, part 33c-2), which the
// service and the command wmanager-agent bios-password both change: not the payload's, which an item holds while it
// runs the command.
const BIOSMutex = `Global\wmanager-bios-password`

// ErrBIOSBusy is the BIOS password's lock held for longer than the wait.
var ErrBIOSBusy = errors.New("the BIOS password is being changed by another of the agent's processes")

// BIOSLock takes the BIOS password's lock, waiting at most wait, and returns its release (agent.Agent.LockBIOS).
func BIOSLock(wait time.Duration) (func(), error) {
	return namedLock(BIOSMutex, wait, "the BIOS password's lock", ErrBIOSBusy)
}

// BIOSUpdateMutex is the lock of the BIOS update's folder (v1.4, part 33d-1), which the commands wmanager-agent
// bios-update fetch and clear change.
const BIOSUpdateMutex = `Global\wmanager-bios-update`

// ErrBIOSUpdateBusy is the BIOS update's lock held for longer than the wait.
var ErrBIOSUpdateBusy = errors.New("the BIOS update is busy in another of the agent's processes (fetched or installed)")

// BIOSUpdateLock takes the BIOS update's lock, waiting at most wait, and returns its release (agent.Agent.LockBIOSUpdate).
func BIOSUpdateLock(wait time.Duration) (func(), error) {
	return namedLock(BIOSUpdateMutex, wait, "the BIOS update's lock", ErrBIOSUpdateBusy)
}

func namedLock(mutex string, wait time.Duration, what string, busy error) (func(), error) {
	runtime.LockOSThread()
	name, err := windows.UTF16PtrFromString(mutex)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if h == 0 {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	switch ev, err := windows.WaitForSingleObject(h, uint32(wait.Milliseconds())); {
	case err != nil:
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("%s: %w", what, err)
	case ev == windows.WAIT_OBJECT_0, ev == windows.WAIT_ABANDONED: // abandoned: the one before ended without it
	default:
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
		return nil, busy
	}
	return func() {
		windows.ReleaseMutex(h)
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
	}, nil
}
