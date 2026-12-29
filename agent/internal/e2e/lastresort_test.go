package e2e

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// lastResort keeps the cleanups of what a test started outside itself (a virtual machine of 4 GB, the kit's
// containers, the test's own), to run them also when the test's own cleanups can't: go test's -timeout panics and
// runs none, and an interrupt (Ctrl-C) or a SIGTERM ends the test binary. On the shared computer a machine left
// running holds its memory until someone looks. Each cleanup runs once, whichever comes first: the test's end
// (t.Cleanup) or the watch.
type lastResort struct {
	mu  sync.Mutex
	fns []func()
}

// watchLastResort starts the watch: on an interrupt or SIGTERM, and when the test's time (t.Deadline) is nearly up
// (25 minutes before, or half of what is left when that is less: a machine's stop may take 15), the cleanups run,
// latest first, and the test binary ends with exit status 1. The watch ends with the test's own cleanups.
func watchLastResort(t *testing.T) *lastResort {
	l := &lastResort{}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var timeUp <-chan time.Time
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	if deadline, ok := t.Deadline(); ok {
		left := time.Until(deadline)
		timer.Reset(left - min(25*time.Minute, left/2))
		timeUp = timer.C
	}
	done := make(chan struct{})
	// Registered first, so it runs last: the watch stays on while the test's own cleanups run
	t.Cleanup(func() {
		close(done)
		stop()
		timer.Stop()
	})
	go func() {
		why := ""
		select {
		case <-done:
			return
		case <-ctx.Done():
			why = "interrupted"
		case <-timeUp:
			why = "the test's time (-timeout) is nearly up"
		}
		fmt.Fprintf(os.Stderr, "e2e: %s: stopping the machine, removing the test's containers and the kit\n", why)
		l.runAll()
		fmt.Fprintf(os.Stderr, "FAIL e2e: %s: cleaned up, ended\n", why)
		os.Exit(1)
	}()
	return l
}

// add registers a cleanup: at the test's end (t.Cleanup), or by the watch, once.
func (l *lastResort) add(t *testing.T, f func()) {
	var once sync.Once
	g := func() { once.Do(f) }
	l.mu.Lock()
	l.fns = append(l.fns, g)
	l.mu.Unlock()
	t.Cleanup(g)
}

func (l *lastResort) runAll() {
	l.mu.Lock()
	fns := slices.Clone(l.fns)
	l.mu.Unlock()
	for _, f := range slices.Backward(fns) {
		f()
	}
}

// TestLastResort runs this test binary again as TestLastResortHelper: its cleanup must run exactly once when its
// time runs out (not go test's panic, which runs none), when it gets a SIGTERM, and when it ends as usual.
func TestLastResort(t *testing.T) {
	for _, c := range []struct {
		mode, timeout string
		fails         bool
	}{
		{"timeout", "4s", true},
		{"signal", "1m", true},
		{"normal", "1m", false},
	} {
		t.Run(c.mode, func(t *testing.T) {
			if c.mode == "signal" && runtime.GOOS == "windows" {
				t.Skip("no SIGTERM to send on Windows")
			}
			dir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestLastResortHelper$", "-test.timeout="+c.timeout, "-test.v")
			cmd.Env = append(os.Environ(), "WM_E2E_LASTRESORT="+c.mode+":"+dir)
			var out strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if c.mode == "signal" {
				for i := 0; i < 100; i++ {
					if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
						break
					}
					time.Sleep(100 * time.Millisecond)
				}
				cmd.Process.Signal(syscall.SIGTERM)
			}
			err := cmd.Wait()
			if c.fails != (err != nil) {
				t.Errorf("ended with %v, failing expected %v:\n%s", err, c.fails, out.String())
			}
			if strings.Contains(out.String(), "panic: test timed out") {
				t.Errorf("go test's panic came first, no cleanup ran:\n%s", out.String())
			}
			if got, _ := os.ReadFile(filepath.Join(dir, "cleaned")); string(got) != "cleaned\n" {
				t.Errorf("the cleanup ran %q, once expected:\n%s", got, out.String())
			}
		})
	}
}

// TestLastResortHelper is TestLastResort's test binary run again (WM_E2E_LASTRESORT=<mode>:<folder>)
func TestLastResortHelper(t *testing.T) {
	mode, dir, ok := strings.Cut(os.Getenv("WM_E2E_LASTRESORT"), ":")
	if !ok {
		t.Skip("run by TestLastResort")
	}
	l := watchLastResort(t)
	l.add(t, func() {
		f, err := os.OpenFile(filepath.Join(dir, "cleaned"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err == nil {
			f.WriteString("cleaned\n")
			f.Close()
		}
	})
	os.WriteFile(filepath.Join(dir, "ready"), nil, 0o644)
	if mode != "normal" {
		time.Sleep(time.Minute) // a test hanging, until its time is up or a signal ends it
	}
}
