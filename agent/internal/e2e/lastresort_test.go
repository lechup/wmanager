package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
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
//
// The signals come on a channel of signal.Notify, not signal.NotifyContext's context: that context also ends when
// its stop is called, as the test's end must, and a select then took the end of a test that passed for an interrupt
// (one time in two, the two cases being ready together).
func watchLastResort(t *testing.T) *lastResort {
	l := &lastResort{}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	var timeUp <-chan time.Time
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	deadline, hasDeadline := t.Deadline()
	if hasDeadline {
		left := time.Until(deadline)
		timer.Reset(left - min(25*time.Minute, left/2))
		timeUp = timer.C
	}
	done := make(chan struct{})
	// Registered first, so it runs last: the watch stays on while the test's own cleanups run
	t.Cleanup(func() {
		signal.Stop(signals)
		timer.Stop()
		close(done)
	})
	go func() {
		why := ""
		select {
		case <-done:
			return
		case s := <-signals:
			why = fmt.Sprintf("signal %q (%d) received", s, s)
		case <-timeUp:
			why = fmt.Sprintf("the test's deadline (-timeout) %s is %s away", deadline.Format(time.RFC3339),
				time.Until(deadline).Round(time.Second))
		}
		select {
		case <-done: // the test ended meanwhile, its cleanups run
			return
		default:
		}
		fmt.Fprintf(os.Stderr, "e2e: %s: stopping the machine, removing the test's containers and the kit\n", why)
		l.runAll()
		fmt.Fprintf(os.Stderr, "FAIL e2e: %s: cleaned up, ended\n", why)
		os.Exit(1)
	}()
	return l
}

// cleanupCommand is a command of a cleanup, in a process group of its own (ownProcessGroup): a Ctrl-C reaches every
// process of the terminal's foreground group, the test's commands among them, and a second one while the watch
// cleans up would otherwise end the cleanup's command too (vm.sh stop halfway), the watch still saying it cleaned up.
// The test binary itself keeps catching them until it ends.
func cleanupCommand(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	ownProcessGroup(cmd)
	return cmd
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

// normalRuns is how many tests with a watch of their own TestLastResortHelper runs in its normal mode: a test's end
// taken for an interrupt or the deadline, as when one of two cases ready together is picked at random, is then seen
// (one in 2^20 left unseen)
const normalRuns = 20

// TestLastResort runs this test binary again as TestLastResortHelper: its cleanup must run exactly once when its
// time runs out (not go test's panic, which runs none), when it gets a SIGTERM, and when it ends as usual (then by
// the test's own cleanup, the watch never taking over); the watch says what made it act. On a signal the cleanup is a
// command (cleanupCommand), and a Ctrl-C sent to the helper's whole process group while it runs must not end it.
func TestLastResort(t *testing.T) {
	for _, c := range []struct {
		mode, timeout string
		fails         bool
		cleaned       int
		says          string // the watch's words, "" for none
	}{
		{"timeout", "4s", true, 1, "the test's deadline (-timeout) "},
		{"signal", "1m", true, 1, `signal "terminated" (15) received`},
		{"normal", "1m", false, normalRuns, ""},
	} {
		t.Run(c.mode, func(t *testing.T) {
			if c.mode == "signal" && runtime.GOOS == "windows" {
				t.Skip("no SIGTERM to send on Windows")
			}
			dir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestLastResortHelper$", "-test.timeout="+c.timeout, "-test.v")
			cmd.Env = append(os.Environ(), "WM_E2E_LASTRESORT="+c.mode+":"+dir)
			ownProcessGroup(cmd) // its group's Ctrl-C (below) not this test's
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
				// The second Ctrl-C of a person waiting, to the whole group, once the cleanup's command runs
				for i := 0; i < 100; i++ {
					if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
						break
					}
					time.Sleep(100 * time.Millisecond)
				}
				if err := interruptGroup(cmd.Process.Pid); err != nil {
					t.Errorf("Ctrl-C to the helper's group: %v", err)
				}
			}
			err := cmd.Wait()
			if c.fails != (err != nil) {
				t.Errorf("ended with %v, failing expected %v:\n%s", err, c.fails, out.String())
			}
			if strings.Contains(out.String(), "panic: test timed out") {
				t.Errorf("go test's panic came first, no cleanup ran:\n%s", out.String())
			}
			if got, _ := os.ReadFile(filepath.Join(dir, "cleaned")); string(got) != strings.Repeat("cleaned\n", c.cleaned) {
				t.Errorf("the cleanup ran %q, %d expected:\n%s", got, c.cleaned, out.String())
			}
			if said := strings.Contains(out.String(), "e2e: "); c.says == "" && said {
				t.Errorf("the watch took over a test that ended as usual:\n%s", out.String())
			} else if c.says != "" && !strings.Contains(out.String(), "e2e: "+c.says) {
				t.Errorf("the watch didn't say %q:\n%s", c.says, out.String())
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
	watched := func(t *testing.T) {
		l := watchLastResort(t)
		l.add(t, func() {
			if mode == "signal" { // a command taking a while, as vm.sh stop does
				cleanupCommand("sh", "-c", `touch "$1/started"; sleep 2; echo cleaned >> "$1/cleaned"`, "sh", dir).Run()
				return
			}
			f, err := os.OpenFile(filepath.Join(dir, "cleaned"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err == nil {
				f.WriteString("cleaned\n")
				f.Close()
			}
		})
	}
	if mode == "normal" {
		for i := range normalRuns {
			t.Run(strconv.Itoa(i), watched)
		}
		return
	}
	watched(t)
	os.WriteFile(filepath.Join(dir, "ready"), nil, 0o644)
	time.Sleep(time.Minute) // a test hanging, until its time is up or a signal ends it
}
