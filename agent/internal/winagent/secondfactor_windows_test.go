package winagent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/user"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/secondfactor"
)

// openPipe opens one of the second factor's pipes as the provider does (identification only), waiting a while for a
// free instance.
func openPipe(pipe string) (windows.Handle, error) {
	name, _ := windows.UTF16PtrFromString(pipe)
	var h windows.Handle
	var err error
	for range 250 {
		h, err = windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return h, err
		}
		time.Sleep(20 * time.Millisecond)
	}
	return h, err
}

// askPipe asks one of the pipes as the provider does: a line, a line back.
func askPipe(pipe, line string) (string, error) {
	h, err := openPipe(pipe)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	if line != "" {
		if err := windows.WriteFile(h, []byte(line), nil, nil); err != nil {
			return "", err
		}
	}
	var got []byte
	buf := make([]byte, 512)
	for {
		var n uint32
		err := windows.ReadFile(h, buf, &n, nil)
		got = append(got, buf[:n]...)
		if strings.HasSuffix(string(got), "\n") {
			return string(got), nil // as the provider: its answer's line read, its end closed
		}
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) || err == nil && n == 0 {
			return string(got), nil
		}
		if err != nil {
			return string(got), err
		}
	}
}

// The pipes: each ask answered with who asks, the sign-in's pipe SYSTEM's alone, the instances kept through asks that
// leave before they are served, never read their answers or send no line, the names not served twice, the stop.
func TestSecondFactorPipe(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("the pipes' names are made under the administrators' prefix: an elevated administrator's test")
	}
	oldSys, oldProg := secondFactorSystemSDDL, secondFactorProgramsSDDL
	oldLine, oldAsk, oldN := secondFactorLineTime, secondFactorAskTime, secondFactorInstances
	t.Cleanup(func() {
		secondFactorSystemSDDL, secondFactorProgramsSDDL = oldSys, oldProg
		secondFactorLineTime, secondFactorAskTime, secondFactorInstances = oldLine, oldAsk, oldN
	})
	// An administrator's test: BA the owner, and let in
	secondFactorSystemSDDL = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)"
	secondFactorProgramsSDDL = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)"
	secondFactorLineTime, secondFactorAskTime, secondFactorInstances = 300*time.Millisecond, time.Second, 4
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	check := func(a secondfactor.Asker, line []byte) []byte {
		return []byte(fmt.Sprintf("ok %s %q\n", a.SID, line))
	}
	go func() { served <- ServeSecondFactor(ctx, check, slog.New(slog.DiscardHandler)) }()
	progs := secondfactor.PipePrograms

	got, err := askPipe(progs, "1\tcredui\temp1\t.\t123456\n")
	if want := fmt.Sprintf("ok %s %q\n", me.Uid, "1\tcredui\temp1\t.\t123456\n"); err != nil || got != want {
		t.Fatalf("answered %q (%v), not %q", got, err, want)
	}
	// The sign-in's pipe: an administrator, not SYSTEM, answered nothing
	if got, err := askPipe(secondfactor.PipeSystem, "1\tlogon\temp1\t.\t123456\n"); got != "" {
		t.Errorf("the sign-in's pipe, not SYSTEM: %q (%v)", got, err)
	}
	// Many at once, more than the instances
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			line := fmt.Sprintf("ask %d\n", i)
			if got, err := askPipe(progs, line); !strings.Contains(got, fmt.Sprintf("%q", line)) {
				t.Errorf("ask %d: %q (%v)", i, got, err)
			}
		}()
	}
	wg.Wait()
	// Askers leaving before they are served (the server's connect then fails): the instances kept
	for range 3 * secondFactorInstances {
		if h, err := openPipe(progs); err == nil {
			windows.CloseHandle(h)
		}
	}
	if got, _ := askPipe(progs, "after leaving\n"); !strings.Contains(got, `"after leaving\n"`) {
		t.Errorf("after askers left: %q", got)
	}
	// Every instance held by askers that never read their answers: each taken back within the ask's time
	var held []windows.Handle
	for range secondFactorInstances {
		h, err := openPipe(progs)
		if err != nil {
			t.Fatal(err)
		}
		windows.WriteFile(h, []byte("held\n"), nil, nil)
		held = append(held, h)
	}
	start := time.Now()
	if got, _ := askPipe(progs, "past the held\n"); !strings.Contains(got, `"past the held\n"`) || time.Since(start) > 3*time.Second {
		t.Errorf("past the held: %q after %v", got, time.Since(start))
	}
	for _, h := range held {
		windows.CloseHandle(h)
	}
	// No line within its time, a line too long: ended, no answer
	start = time.Now()
	if got, _ := askPipe(progs, ""); got != "" || time.Since(start) > 2*time.Second {
		t.Errorf("no line: %q after %v", got, time.Since(start))
	}
	if got, _ := askPipe(progs, strings.Repeat("x", secondfactor.MaxRequest+600)); got != "" {
		t.Errorf("too long: %q", got)
	}
	// The names taken: a second server serves nothing
	if err := ServeSecondFactor(ctx, check, slog.New(slog.DiscardHandler)); !errors.Is(err, errSecondFactorPipeTaken) {
		t.Errorf("a second server: %v", err)
	}
	if got, _ := askPipe(progs, "after\n"); !strings.Contains(got, `"after\n"`) {
		t.Errorf("served after: %q", got)
	}
	// The stop, an asker holding an instance
	h, err := openPipe(progs)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	windows.WriteFile(h, []byte("held at the stop\n"), nil, nil)
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("stopped: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not stopped")
	}
	if _, err := askPipe(progs, "gone\n"); err == nil {
		t.Error("answered after the stop")
	}

	// The sign-in's pipe as the agent makes it, SYSTEM alone let in: an administrator not let in. One instance each:
	// making another is checked against the pipe's access list (reading, writing and making instances), which gives
	// them to SYSTEM alone, so the agent, not this test, makes the rest (trial 73b)
	secondFactorSystemSDDL, secondFactorInstances = "O:BAD:P(A;;GA;;;SY)", 1
	ctx2, cancel2 := context.WithCancel(context.Background())
	served2 := make(chan error, 1)
	go func() { served2 <- ServeSecondFactor(ctx2, check, slog.New(slog.DiscardHandler)) }()
	if _, err := askPipe(progs, "up\n"); err != nil {
		t.Errorf("the programs' pipe: %v", err)
	}
	if _, err := openPipe(secondfactor.PipeSystem); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Errorf("the sign-in's pipe opened by an administrator: %v", err)
	}
	cancel2()
	if err := <-served2; err != nil {
		t.Errorf("stopped: %v", err)
	}
}

// The warnings of asks not answered: secondFactorWarns a minute, the next told, then none until the next minute.
func TestWarnBound(t *testing.T) {
	var w warnBound
	now := time.Unix(1_800_000_000, 0)
	warns, pasts := 0, 0
	for range 3 * secondFactorWarns {
		warn, past := w.take(now)
		if warn {
			warns++
		}
		if past {
			pasts++
		}
	}
	if warns != secondFactorWarns || pasts != 1 {
		t.Errorf("%d warned, %d told past", warns, pasts)
	}
	if warn, _ := w.take(now.Add(time.Minute)); !warn {
		t.Error("the next minute not warned")
	}
}

// ResolveAccount: this computer's own user, by its name as Windows reads it; no one else.
func TestResolveAccount(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dom, name, _ := strings.Cut(me.Username, `\`)
	netbios, _ := windows.ComputerName()
	if !strings.EqualFold(dom, netbios) {
		t.Skipf("the test's account %s isn't this computer's own", me.Username)
	}
	for _, u := range []struct{ user, domain string }{{name, netbios}, {`.\` + name, ""}, {netbios + `\` + name, ""},
		{strings.ToUpper(name), netbios}} {
		a, err := ResolveAccount(u.user, u.domain)
		if err != nil || a.SID != me.Uid || !a.Local {
			t.Errorf("%q %q: %+v %v", u.user, u.domain, a, err)
		}
	}
	for _, u := range []struct{ user, domain string }{{"no-such-account-wm", netbios}, {`NT AUTHORITY\SYSTEM`, ""},
		{"Administrators", netbios}, {`MicrosoftAccount\someone@example.com`, ""}} {
		if a, err := ResolveAccount(u.user, u.domain); err == nil {
			t.Errorf("%q %q: %+v", u.user, u.domain, a)
		}
	}
}
