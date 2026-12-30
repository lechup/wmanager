package winagent

import (
	"context"
	"errors"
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
	if got[0].Record != oldest || got[0].At.IsZero() || got[0].Provider == "" {
		t.Fatalf("the oldest %d: %+v", oldest, got[0])
	}
	var last int64
	if _, err := queryEventsFlags("Application", "*", 1, evtQueryReverseDirection, func(b []byte) error {
		e, err := activity.ParseEvent(b)
		last = e.Record
		return err
	}); err != nil || last < newest {
		t.Fatalf("the newest %d, read %d (%v)", newest, last, err)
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
	prints, printsErr := readChannel(activity.PrintLog) // a runner without the print service has none
	t.Logf("found: the audit %d, the Security log %d bytes, the print log %+v (%v)", before, sec.MaxSize, prints, printsErr)
	var on atomic.Bool
	on.Store(true)
	a := &Activity{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		Gathering: func(time.Time) bool { return on.Load() }}
	a.store = activity.Store{Dir: a.Dir}
	a.g = activity.NewGatherer(time.Local)
	a.src.NetworkTo = time.Now().AddDate(1, 0, 0) // SRUM's read not started here (TestSrumRead): its shadow copy's events
	t.Cleanup(func() {                            // set back, should the test stop before
		f := activity.Found{ProcessAudit: before, SecurityMaxSize: sec.MaxSize}
		if printsErr == nil {
			f.PrintLog = &prints.Enabled
		}
		if err := setBack(f, true, a.Log); err != nil {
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
	if f := a.src.Found; f == nil || f.ProcessAudit != before || f.SecurityMaxSize != sec.MaxSize ||
		printsErr == nil && (f.PrintLog == nil || *f.PrintLog != prints.Enabled) {
		t.Fatalf("found: %+v", f)
	}
	if c, err := readChannel(activity.PrintLog); printsErr == nil && (err != nil || !c.Enabled) {
		t.Fatal("the print log:", c, err)
	}
	mark, ok := a.src.Bookmarks[securityLog]
	if !ok || !a.src.Periods.On() {
		t.Fatalf("%+v", a.src)
	}
	kept, err := a.store.LoadSources()
	if err != nil || kept.Found == nil || !kept.Periods.On() {
		t.Fatalf("kept: %+v %v", kept, err)
	}
	// The bookmark is the log's newest record (none before it but older)
	if _, newest, err := logRecords(securityLog); err != nil || mark < newest-50 || mark > newest {
		t.Fatalf("the bookmark %d, the log's newest %d (%v)", mark, newest, err)
	}
	// A program started now: its event, as the reader reads it
	sys, _ := windows.GetSystemDirectory()
	ran := time.Now()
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
				seen = seen || ok && strings.HasSuffix(strings.ToLower(p), `\whoami.exe`) && !e.At.Before(ran.Add(-time.Second))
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
	if c, err := readChannel(activity.PrintLog); printsErr == nil && (err != nil || c.Enabled != prints.Enabled) {
		t.Fatal("the print log not set back:", c, prints, err)
	}
	// A log set off is cleared all the same (a print in the moment before it was set off: cleared at the next read)
	if printsErr == nil && !prints.Enabled {
		if err := clearLog(activity.PrintLog); err != nil {
			t.Fatal("the print log, off, not cleared:", err)
		}
	}
	// Read on till a read a while after the end (Settle), then off still: nothing read, nothing set
	if !a.src.Unread {
		t.Fatal("the period's end done at once")
	}
	a.sources(time.Now().Add(Settle))
	if a.src.Unread {
		t.Fatalf("the period's end not done: %+v", a.src)
	}
	m := a.src.Bookmarks[securityLog]
	exec.Command(filepath.Join(sys, "whoami.exe")).Run()
	a.sources(time.Now().Add(2 * Settle))
	if a.src.Bookmarks[securityLog] != m || a.src.Found != nil {
		t.Fatalf("%+v", a.src)
	}
}

// TestPowerRead reads the computer's power: the battery report (where Windows makes one: not on every Windows
// Server) and the returns from sleep, over the last three days taken as gathered.
func TestPowerRead(t *testing.T) {
	a := &Activity{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	a.store = activity.Store{Dir: a.Dir}
	a.g = activity.NewGatherer(time.Local)
	a.src.Periods = activity.Periods{{From: time.Now().Add(-72 * time.Hour)}}
	a.people, a.failed = map[string]person{}, map[string]bool{}
	if !a.readSleeps() {
		t.Fatal("the returns from sleep not read")
	}
	// The boots' types (Fast Startup's left out of hibernations): this computer's boot is there, its type read
	types := []string{}
	if _, err := queryEvents(activity.SystemLog, bootQuery(time.Now().AddDate(0, 0, -30), time.Now()), 50, func(b []byte) error {
		e, err := activity.ParseEvent(b)
		if err == nil {
			types = append(types, e.Data["BootType"])
		}
		return err
	}); err != nil || len(types) == 0 || types[len(types)-1] == "" {
		t.Fatalf("the boots' types %q (%v)", types, err)
	}
	t.Logf("the boots' types: %q; Fast Startup's from the last 3 days: %v", types, a.fastStartup(time.Now().Add(-72*time.Hour), time.Now()))
	sys, _ := windows.GetSystemDirectory()
	file := filepath.Join(t.TempDir(), "report.xml")
	out, err := exec.Command(filepath.Join(sys, "powercfg.exe"), "/batteryreport", "/xml", "/output", file).CombinedOutput()
	if err != nil {
		t.Skipf("no battery report here: %v %s", err, out)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	r, err := activity.ParseBatteryReport(b)
	if err != nil {
		t.Fatalf("%v: %.2000s", err, b)
	}
	t.Logf("the report: %s, %d stretches active, batteries %+v", r.Scan.Local(), len(r.Stretches), r.Batteries)
	if !a.readPower() {
		t.Fatal("the battery report not read")
	}
	if _, err := os.Stat(filepath.Join(a.Dir, "battery-report.xml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the report left:", err)
	}
	var on int64
	for _, date := range a.g.Dates() {
		for _, d := range a.g.Days(date) {
			if d.Employee == activity.Computer && d.Power != nil {
				t.Logf("%s: %+v", date, *d.Power)
				on += d.Power.OnMainsMs + d.Power.OnBatteryMs
			}
		}
	}
	if len(r.Stretches) > 0 && on == 0 {
		t.Fatal("no time active counted")
	}
}

// TestSrumRead reads SRUM's network as the service does (a shadow copy, repaired, read through esent.dll), the last
// 10 days taken as gathered; on a test machine only (it makes a shadow copy).
func TestSrumRead(t *testing.T) {
	if os.Getenv("WMANAGER_TEST_MACHINE") != "1" {
		t.Skip("not a test machine")
	}
	if _, err := os.Stat(SrumFile); err != nil {
		t.Skip("no SRUM here:", err)
	}
	a := &Activity{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	a.store = activity.Store{Dir: a.Dir}
	a.g = activity.NewGatherer(time.Local)
	now := time.Now()
	a.src.Periods = activity.Periods{{From: now.AddDate(0, 0, -10)}}
	if !a.src.NetworkDue(now.Truncate(24 * time.Hour).Add(36 * time.Hour)) {
		t.Fatal("not due")
	}
	r := fetchSrum(context.Background(), filepath.Join(a.Dir, "srum"), a.src.NetworkFloor())
	if _, err := os.Stat(filepath.Join(a.Dir, "srum")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the copy left:", err)
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Logf("read in %s: %d ids, %d rows after the floor, the newest %s, no table %v, devices %v", r.took, len(r.ids),
		len(r.rows), r.newest, r.noTable, r.devices)
	a.countNetwork(r)
	if !r.noTable && r.newest.IsZero() || a.src.NetworkTo.IsZero() {
		t.Fatalf("nothing decided: %+v", a.src)
	}
	// Read again: none counted twice
	sums := func() (n int64) {
		for _, date := range a.g.Dates() {
			for _, d := range a.g.Days(date) {
				for _, u := range d.Network {
					n += u.SentBytes + u.RecvBytes
				}
			}
		}
		return n
	}
	first := sums()
	again := fetchSrum(context.Background(), filepath.Join(a.Dir, "srum"), a.src.NetworkFloor())
	a.countNetwork(again)
	if again.err != nil || len(again.rows) > len(r.rows) || sums() < first {
		t.Fatalf("again: %v, %d rows, %d bytes after %d", again.err, len(again.rows), sums(), first)
	}
	for _, date := range a.g.Dates() {
		for _, d := range a.g.Days(date) {
			var sent, recv int64
			for _, n := range d.Network {
				sent, recv = sent+n.SentBytes, recv+n.RecvBytes
			}
			t.Logf("%s %s: %d programs, %d sent, %d received; %+v", date, d.Employee, len(d.Network), sent, recv,
				d.Network[:min(3, len(d.Network))])
		}
	}
}
