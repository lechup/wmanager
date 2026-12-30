package winagent

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/activity"
)

// The event log's functions read a log as the agent does: its records' numbers, and each event's XML read
func TestEventLogRead(t *testing.T) {
	oldest, newest, err := logRecords("Application")
	if err != nil {
		t.Fatal(err)
	}
	if newest < oldest || newest == 0 {
		t.Fatalf("the records %d to %d", oldest, newest)
	}
	var got []activity.Event
	n, err := queryEvents("Application", "*", 50, func(b []byte) error {
		e, err := activity.ParseEvent(b)
		if err != nil {
			return fmt.Errorf("%w: %.300s", err, b)
		}
		got = append(got, e)
		return nil
	})
	if err != nil || n == 0 || n != len(got) {
		t.Fatal(n, len(got), err)
	}
	if got[0].Record < oldest || got[0].At.IsZero() || got[0].Provider == "" {
		t.Fatalf("%+v", got[0])
	}
	for i := 1; i < len(got); i++ {
		if got[i].Record <= got[i-1].Record {
			t.Fatalf("not oldest first: %d after %d", got[i].Record, got[i-1].Record)
		}
	}
	if _, _, err := logRecords("No-Such-Log/Operational"); err == nil {
		t.Error("a log not there read")
	}
	// The Security log's and the audit's settings, read as SYSTEM or an administrator
	c, err := readChannel(securityLog)
	if err != nil || !c.Enabled || c.MaxSize == 0 {
		t.Fatal(c, err)
	}
	if _, err := auditPolicy(auditProcessCreation); err != nil {
		t.Fatal(err)
	}
}

// While gathering is on, the audit of process creation is on and the Security log large; the programs started are
// read after the bookmark; once it stops, both are set back as found
func TestActivitySourcesSet(t *testing.T) {
	if os.Getenv("WMANAGER_TEST_MACHINE") != "1" {
		t.Skip("WMANAGER_TEST_MACHINE=1, as an administrator: it sets the computer's audit and its Security log")
	}
	before, err := auditPolicy(auditProcessCreation)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := readChannel(securityLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("found: the audit %d, the Security log %d bytes", before, sec.MaxSize)
	var on atomic.Bool
	on.Store(true)
	a := &Activity{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		Gathering: func(time.Time) bool { return on.Load() }}
	a.store = activity.Store{Dir: a.Dir}
	a.g = activity.NewGatherer(time.Local)
	t.Cleanup(func() { // set back, should the test stop before
		if err := setBack(activity.Found{ProcessAudit: before, SecurityMaxSize: sec.MaxSize}, a.Log); err != nil {
			t.Error(err)
		}
	})
	a.sources(time.Now())
	if audit, err := auditPolicy(auditProcessCreation); err != nil || audit&auditSuccess == 0 {
		t.Fatal("the audit of process creation:", audit, err)
	}
	if c, err := readChannel(securityLog); err != nil || c.MaxSize < SecurityLogSize {
		t.Fatal("the Security log:", c, err)
	}
	if f := a.src.Found; f == nil || f.ProcessAudit != before || f.SecurityMaxSize != sec.MaxSize {
		t.Fatalf("found: %+v", f)
	}
	mark, ok := a.src.Bookmarks[securityLog]
	if !ok || !a.src.Periods.On() {
		t.Fatalf("%+v", a.src)
	}
	kept, err := a.store.LoadSources()
	if err != nil || kept.Found == nil || !kept.Periods.On() {
		t.Fatalf("kept: %+v %v", kept, err)
	}
	// A program started now: its event, as the reader reads it
	sys, _ := windows.GetSystemDirectory()
	if err := exec.Command(filepath.Join(sys, "whoami.exe")).Run(); err != nil {
		t.Fatal(err)
	}
	seen := false
	for i := 0; i < 20 && !seen; i++ {
		if i > 0 {
			time.Sleep(500 * time.Millisecond)
		}
		_, err := queryEvents(securityLog, fmt.Sprintf("*[System[(EventID=4688) and (EventRecordID > %d)]]", mark), 5000,
			func(b []byte) error {
				e, err := activity.ParseEvent(b)
				if err != nil {
					return err
				}
				_, p, ok := activity.StartedOf(e)
				seen = seen || ok && strings.HasSuffix(strings.ToLower(p), `\whoami.exe`)
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !seen {
		t.Fatal("whoami.exe's start not in the Security log")
	}
	a.sources(time.Now())
	if a.src.Bookmarks[securityLog] <= mark {
		oldest, newest, err := logRecords(securityLog)
		t.Logf("the log's records %d to %d (%v), the period from %s", oldest, newest, err,
			a.src.Periods[0].From.UTC().Format("2006-01-02T15:04:05.000Z"))
		for _, q := range []string{
			fmt.Sprintf("*[System[(EventID=4688) and (EventRecordID > %d)]]", mark),
			fmt.Sprintf("*[System[(EventID=4688) and (EventRecordID > %d) and TimeCreated[@SystemTime >= '%s']]]", mark,
				a.src.Periods[0].From.UTC().Format("2006-01-02T15:04:05.000Z")),
		} {
			n, err := queryEvents(securityLog, q, 100, func(b []byte) error {
				e, _ := activity.ParseEvent(b)
				_, p, _ := activity.StartedOf(e)
				t.Logf("  %d %s %s", e.Record, e.At.Format(time.RFC3339Nano), p)
				return nil
			})
			t.Logf("%s: %d %v", q, n, err)
		}
		t.Fatalf("the bookmark %d, before %d", a.src.Bookmarks[securityLog], mark)
	}
	// Off: set back, and read once more
	on.Store(false)
	a.sources(time.Now())
	if a.src.Found != nil || a.src.Periods.On() || len(a.src.Periods) != 1 {
		t.Fatalf("%+v", a.src)
	}
	if audit, err := auditPolicy(auditProcessCreation); err != nil || before&auditSuccess == 0 && audit != before {
		t.Fatal("the audit not set back:", audit, before, err)
	}
	if c, err := readChannel(securityLog); err != nil || sec.MaxSize < SecurityLogSize && c.MaxSize != sec.MaxSize {
		t.Fatal("the Security log not set back:", c, sec, err)
	}
	// Off still: nothing read, nothing set
	m := a.src.Bookmarks[securityLog]
	exec.Command(filepath.Join(sys, "whoami.exe")).Run()
	a.sources(time.Now())
	if a.src.Bookmarks[securityLog] != m || a.src.Found != nil {
		t.Fatalf("%+v", a.src)
	}
}
