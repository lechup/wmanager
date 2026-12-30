package winagent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/activity"
)

// The helper's sample of this session is one the service takes, whatever the session is (on the CI's runner, a
// service's session without a foreground window, or a desktop's)
func TestActivitySample(t *testing.T) {
	h := &helper{names: map[string]string{}}
	h.refresh()
	for range 3 {
		line := h.sample().Line()
		s, err := activity.ParseSample(line)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		t.Logf("%s (as taken: %+v)", line, s)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("the pipe is closed") }

// The helper ends once its output is gone (the service stopped)
func TestActivityHelperEnds(t *testing.T) {
	done := make(chan int)
	go func() { done <- ActivityHelper(failingWriter{}) }()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the helper didn't end")
	}
}

// The sessions read as the service reads them, and this process's account told an employee's or not without an error
func TestActivitySessions(t *testing.T) {
	list, err := readSessions()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("employees' sessions: %+v", list)
	var id uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &id); err != nil {
		t.Fatal(err)
	}
	si, err := querySession(id)
	if err != nil {
		t.Fatalf("session %d: %v", id, err)
	}
	t.Logf("session %d: %+v", id, si)
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	employee, err := employeeOf(token)
	if err != nil {
		t.Fatalf("this account: %v", err)
	}
	if employee != "" {
		t.Fatalf("this account taken for an employee's: %s", employee)
	}
}

// Closing the service's end of a helper's pipe ends a read waiting on it, though another process holds the other end
// (an employee may hand it on): the service's stop doesn't wait on it
func TestActivityPipeClosed(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pw.Close() // held open all along
	done := make(chan error, 1)
	go func() {
		_, err := bufio.NewReader(pr).ReadSlice('\n')
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	pr.Close()
	select {
	case err := <-done:
		if !isPipeEnd(err) {
			t.Fatalf("the read ended with %v, not as at the pipe's end", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the read waits on")
	}
}

func TestEmployeeMark(t *testing.T) {
	for in, want := range map[string]string{
		"wmanager:e:0123456789abcdef0123456789abcdef":   "0123456789abcdef0123456789abcdef",
		"wmanager:e:0123456789ABCDEF0123456789abcdef":   "",
		"wmanager:e:0123456789abcdef0123456789abcdef ":  "",
		"x wmanager:e:0123456789abcdef0123456789abcdef": "",
		"wmanager:e:trial-s1":                           "",
		"":                                              "",
	} {
		got := ""
		if m := employeeMark.FindStringSubmatch(in); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// TestActivityTrial is part 44a-2's trial on a test machine (only with WMANAGER_ACTIVITY_TRIAL=1, as SYSTEM, an
// employee's account signed in): the gathering run as the service runs it for WMANAGER_ACTIVITY_MINUTES (10), the
// helper from WMANAGER_ACTIVITY_HELPER (wmanager-agent.exe in a folder the users may read and not write), the days
// kept in C:\ProgramData\wm-trial-act\activity (a folder of its own the users may not change); its log and the days at its end printed.
func TestActivityTrial(t *testing.T) {
	if os.Getenv("WMANAGER_ACTIVITY_TRIAL") != "1" {
		t.Skip("the trial of the gathering: WMANAGER_ACTIVITY_TRIAL=1, as SYSTEM, an employee signed in")
	}
	minutes, err := strconv.Atoi(os.Getenv("WMANAGER_ACTIVITY_MINUTES"))
	if err != nil {
		minutes = 10
	}
	// Gathering on but for its last two minutes, the sources read each minute (part 44b-1): Windows' settings set, and
	// set back at its end
	end := time.Now().Add(time.Duration(minutes) * time.Minute)
	a := &Activity{Dir: `C:\ProgramData\wm-trial-act\activity`, Helper: os.Getenv("WMANAGER_ACTIVITY_HELPER"),
		Log:          slog.New(slog.NewTextHandler(os.Stdout, nil)),
		Gathering:    func(now time.Time) bool { return now.Before(end.Add(-2 * time.Minute)) },
		SourcesEvery: time.Minute}
	report := func(when string) {
		audit, err := auditPolicy(auditProcessCreation)
		c, err2 := readChannel(securityLog)
		t.Logf("%s: the audit of process creation %d (%v), the Security log %+v (%v)", when, audit, err, c, err2)
	}
	report("before")
	_, system, _ := logRecords("System") // the security events after it: the print log's own clears left out (44b-2)
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	report("after")
	c, err := readChannel(activity.PrintLog)
	t.Logf("the print log after: %+v (%v)", c, err)
	queryEvents("System", fmt.Sprintf("*[System[(EventID=104) and (EventRecordID > %d)]]", system), 50, func(b []byte) error {
		e, _ := activity.ParseEvent(b)
		t.Logf("a log cleared, as Windows wrote it: %s %s by %s", e.At.Local().Format(time.TimeOnly), e.Data["Channel"], e.Data["SubjectUserName"])
		return nil
	})
	read, err := ReadSecurityEvents(context.Background(), map[string]int64{"System": system}, 500)
	for _, e := range read.Events {
		if e.Log == "System" {
			t.Logf("a security event of the System log: %s %v", e.Kind, e.Fields)
		}
	}
	t.Logf("the security events read: %d (%v)", len(read.Events), err)
	n := 0
	queryEvents(activity.PrintLog, "*", 1000, func([]byte) error { n++; return nil })
	t.Logf("the print log holds %d events", n)
	for _, date := range a.g.Dates() {
		b, _ := json.MarshalIndent(a.g.Days(date), "", "  ")
		t.Logf("%s:\n%s", date, b)
	}
	b, _ := json.MarshalIndent(a.src, "", "  ")
	t.Logf("the sources:\n%s", b)
}
