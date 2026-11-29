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
	runtime.LockOSThread()
	name, err := windows.UTF16PtrFromString(RunMutex)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if h == 0 {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("the payload's lock: %w", err)
	}
	switch ev, err := windows.WaitForSingleObject(h, uint32(SwapWait.Milliseconds())); {
	case err != nil:
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("the payload's lock: %w", err)
	case ev == windows.WAIT_OBJECT_0, ev == windows.WAIT_ABANDONED: // abandoned: the run before ended without it
	default:
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
		return nil, ErrRunning
	}
	return func() {
		windows.ReleaseMutex(h)
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
	}, nil
}
