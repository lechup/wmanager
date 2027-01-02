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

// askPipe asks the second factor's pipe as the provider does: identification only, a line, a line back.
func askPipe(t *testing.T, line string) (string, error) {
	t.Helper()
	name, _ := windows.UTF16PtrFromString(secondfactor.PipeName)
	var h windows.Handle
	var err error
	for range 50 {
		h, err = windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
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
		// The agent closes its end after the answer: broken, or not connected once it has disconnected
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) || err == nil && n == 0 {
			return string(got), nil
		}
		if err != nil {
			return string(got), err
		}
	}
}

// The pipe: each ask answered with who asks, one instance there all the time, the name not served twice, an ask
// that sends no line or too long a one ended, the stop.
func TestSecondFactorPipe(t *testing.T) {
	old, oldTime := secondFactorPipeSDDL, secondFactorAskTime
	t.Cleanup(func() { secondFactorPipeSDDL, secondFactorAskTime = old, oldTime })
	secondFactorPipeSDDL = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)" // an administrator's test: BA the owner
	secondFactorAskTime = time.Second
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	check := func(a secondfactor.Asker, line []byte) []byte {
		return []byte(fmt.Sprintf("ok %s %q\n", a.SID, line))
	}
	go func() { served <- ServeSecondFactor(ctx, check, slog.New(slog.DiscardHandler)) }()

	got, err := askPipe(t, "1\tlogon\temp1\t.\t123456\n")
	if want := fmt.Sprintf("ok %s %q\n", me.Uid, "1\tlogon\temp1\t.\t123456\n"); err != nil || got != want {
		t.Fatalf("answered %q (%v), not %q", got, err, want)
	}
	// Many at once
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			line := fmt.Sprintf("ask %d\n", i)
			if got, _ := askPipe(t, line); !strings.Contains(got, fmt.Sprintf("%q", line)) {
				t.Errorf("ask %d: %q", i, got)
			}
		}()
	}
	wg.Wait()
	// The name taken: a second server serves nothing
	if err := ServeSecondFactor(ctx, check, slog.New(slog.DiscardHandler)); !errors.Is(err, errSecondFactorPipeTaken) {
		t.Errorf("a second server: %v", err)
	}
	// No line within the time, a line too long: ended, no answer
	start := time.Now()
	if got, _ := askPipe(t, ""); got != "" || time.Since(start) > 5*time.Second {
		t.Errorf("no line: %q after %v", got, time.Since(start))
	}
	if got, _ := askPipe(t, strings.Repeat("x", secondfactor.MaxRequest+600)); got != "" {
		t.Errorf("too long: %q", got)
	}
	if got, _ := askPipe(t, "after\n"); !strings.Contains(got, `"after\n"`) {
		t.Errorf("served after: %q", got)
	}
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("stopped: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("not stopped")
	}
	if _, err := askPipe(t, "gone\n"); err == nil {
		t.Error("answered after the stop")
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
