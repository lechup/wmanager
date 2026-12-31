package activity

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	_ "time/tzdata" // the zones of TestPowerDaysZones on any machine
)

func TestPeriods(t *testing.T) {
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	var p Periods
	if p.On() || p.Covers(at) {
		t.Fatal("empty")
	}
	p.Turn(false, at) // off, nothing open: nothing
	p.Turn(true, at)
	p.Turn(true, at.Add(time.Hour)) // on still: the same period
	if len(p) != 1 || !p.On() || !p.Covers(at) || p.Covers(at.Add(-time.Second)) || !p.Covers(at.Add(48*time.Hour)) {
		t.Fatalf("%+v", p)
	}
	p.Turn(false, at.Add(2*time.Hour))
	if p.On() || !p.Covers(at.Add(2*time.Hour-time.Second)) || p.Covers(at.Add(2*time.Hour)) {
		t.Fatalf("%+v", p)
	}
	p.Turn(true, at.Add(5*time.Hour))
	if !p.Covers(at.Add(6*time.Hour)) || p.Covers(at.Add(3*time.Hour)) || len(p) != 2 {
		t.Fatalf("%+v", p)
	}
	// Closed before its start (a clock set back): it goes
	p.Turn(false, at.Add(4*time.Hour))
	if len(p) != 1 || p.On() {
		t.Fatalf("%+v", p)
	}
	p.Turn(true, at.Add(10*time.Hour))
	p.Prune(at.Add(3 * time.Hour)) // the first closed before: dropped; the open one stays
	if len(p) != 1 || !p.On() || p[0].From != at.Add(10*time.Hour) {
		t.Fatalf("%+v", p)
	}
}

func TestSourcesKept(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	s, err := st.LoadSources()
	if err != nil || s.Periods != nil || s.Found != nil {
		t.Fatal(s, err)
	}
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	s.Periods.Turn(true, at)
	s.Bookmarks = map[string]int64{"Security": 42}
	s.Found = &Found{ProcessAudit: 2, SecurityMaxSize: 20 << 20}
	if err := st.SaveSources(s); err != nil {
		t.Fatal(err)
	}
	got, err := st.LoadSources()
	if err != nil || len(got.Periods) != 1 || !got.Periods[0].From.Equal(at) || !got.Periods.On() ||
		got.Bookmarks["Security"] != 42 || *got.Found != *s.Found {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestResume(t *testing.T) {
	for _, c := range []struct {
		mark           int64
		known          bool
		oldest, newest int64
		after, lost    int64
	}{
		{0, false, 100, 200, 0, 0}, // the first read: the whole log
		{150, true, 100, 200, 150, 0},
		{200, true, 100, 200, 200, 0}, // read to its newest
		{150, true, 0, 0, 150, 0},     // empty (cleared): its numbers go on
		{150, true, 160, 300, 150, 9}, // rolled over: 151 to 159 gone
		{150, true, 1, 20, 0, -1},     // made anew
	} {
		if after, lost := Resume(c.mark, c.known, c.oldest, c.newest); after != c.after || lost != c.lost {
			t.Errorf("%+v: %d %d", c, after, lost)
		}
	}
}

// A process creation as Windows 11 writes it (trial 55's shape)
const started4688 = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4688</EventID><Version>2</Version><Level>0</Level><Task>13312</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2026-12-30T12:58:01.1234567Z'/><EventRecordID>5366</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='9524'/><Channel>Security</Channel><Computer>WM-TEST-PRO</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>%s</Data><Data Name='SubjectUserName'>emp1</Data><Data Name='SubjectDomainName'>WM-TEST-PRO</Data><Data Name='SubjectLogonId'>0x2f5c1</Data><Data Name='NewProcessId'>0x1a2c</Data><Data Name='NewProcessName'>C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe</Data><Data Name='TokenElevationType'>%%1936</Data><Data Name='ProcessId'>0x10f4</Data><Data Name='CommandLine'></Data><Data Name='TargetUserSid'>%s</Data><Data Name='TargetUserName'>-</Data><Data Name='TargetDomainName'>-</Data><Data Name='TargetLogonId'>0x0</Data><Data Name='ParentProcessName'>C:\Windows\explorer.exe</Data><Data Name='MandatoryLabel'>S-1-16-8192</Data></EventData></Event>`

func event4688(subject, target string) string {
	return strings.Replace(strings.Replace(started4688, "%s", subject, 1), "%s", target, 1)
}

func TestParseEvent(t *testing.T) {
	e, err := ParseEvent([]byte(event4688("S-1-5-21-1-2-3-1001", "S-1-0-0")))
	if err != nil {
		t.Fatal(err)
	}
	if e.ID != 4688 || e.Record != 5366 || e.Provider != SecurityAudits ||
		!e.At.Equal(time.Date(2026, 12, 30, 12, 58, 1, 123456700, time.UTC)) ||
		e.Data["NewProcessName"] != `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` ||
		e.Data["TokenElevationType"] != "%%1936" || e.Data["CommandLine"] != "" || len(e.Data) != 15 {
		t.Fatalf("%+v", e)
	}
	// UserData's items by their names, and the System part's UserID (a print's event 307, part 44b-2's shape)
	e, err = ParseEvent([]byte(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-PrintService'/><EventID>307</EventID><TimeCreated SystemTime='2026-12-30T13:00:00Z'/><EventRecordID>7</EventRecordID><Security UserID='S-1-5-21-1-2-3-1001'/></System><UserData><DocumentPrinted xmlns='http://manifests.microsoft.com/win/2005/08/windows/printing/spooler/core/events'><Param1>3</Param1><Param2>Drukuj dokument</Param2><Param3>emp1</Param3></DocumentPrinted></UserData></Event>`))
	if err != nil || e.ID != 307 || e.User != "S-1-5-21-1-2-3-1001" || e.Data["Param1"] != "3" || e.Data["Param3"] != "emp1" {
		t.Fatalf("%+v %v", e, err)
	}
	// A name with a character XML doesn't allow, or bytes not UTF-8: read, the character as U+FFFD
	odd := strings.Replace(event4688("S-1-5-21-1-2-3-1001", "S-1-0-0"), `msedge.exe`, "ms\uffffedge\x01\xff.exe", 1)
	if e, err := ParseEvent([]byte(odd)); err != nil || !strings.HasSuffix(e.Data["NewProcessName"], "ms\ufffdedge\ufffd\ufffd.exe") {
		t.Fatalf("%q %v", e.Data["NewProcessName"], err)
	}
	// A character reference XML doesn't allow (a name a client sends): read, as U+FFFD; others kept
	ref := strings.Replace(event4688("S-1-5-21-1-2-3-1001", "S-1-0-0"), `msedge.exe`, "a&#x1;b&#0;c&#xFFFF;d&#65;e&amp;&#x1F600;.exe", 1)
	if e, err := ParseEvent([]byte(ref)); err != nil || !strings.HasSuffix(e.Data["NewProcessName"], "a\ufffdb\ufffdc\ufffddAe&\U0001F600.exe") {
		t.Fatalf("%q %v", e.Data["NewProcessName"], err)
	}
	// The record's number alone
	if r, err := RecordOf([]byte(ref)); err != nil || r != 5366 {
		t.Fatal(r, err)
	}
	for _, bad := range []string{"<Event/>", "<EventRecordID>x</EventRecordID>", "<EventRecordID>0</EventRecordID>", "<EventRecordID>12"} {
		if _, err := RecordOf([]byte(bad)); err == nil {
			t.Errorf("a record of %q", bad)
		}
	}
	for _, bad := range []string{
		`<Event><System><EventID>x</EventID><EventRecordID>1</EventRecordID><TimeCreated SystemTime='2026-12-30T13:00:00Z'/></System></Event>`,
		`<Event><System><EventID>1</EventID><TimeCreated SystemTime='2026-12-30T13:00:00Z'/></System></Event>`,
		`<Event><System><EventID>1</EventID><EventRecordID>1</EventRecordID></System></Event>`,
		`<Event><System><EventID>1</EventID>`,
		strings.Replace(event4688("S-1-5-21-1-2-3-1001", "S-1-0-0"), "<Data Name='CommandLine'>",
			"<Data Name='CommandLine'>"+strings.Repeat("a", MaxEventXML), 1), // a whole event, too long
	} {
		if _, err := ParseEvent([]byte(bad)); err == nil {
			t.Errorf("read: %.80s", bad)
		}
	}
}

func TestStartedOf(t *testing.T) {
	for _, c := range []struct {
		subject, target, sid string
	}{
		{"S-1-5-21-1-2-3-1001", "S-1-0-0", "S-1-5-21-1-2-3-1001"},  // one the person started
		{"S-1-5-18", "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001"}, // one Windows started for them
		{"S-1-5-18", "S-1-0-0", "S-1-5-18"},                        // Windows' own: not an employee's, left by the caller
		{"S-1-0-0", "S-1-0-0", ""},
		{"-", "", ""},
	} {
		e, err := ParseEvent([]byte(event4688(c.subject, c.target)))
		if err != nil {
			t.Fatal(err)
		}
		sid, program, ok := StartedOf(e)
		if sid != c.sid || ok != (c.sid != "") || ok && program != `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` {
			t.Errorf("%+v: %q %q %v", c, sid, program, ok)
		}
	}
	e, _ := ParseEvent([]byte(event4688("S-1-5-21-1-2-3-1001", "S-1-0-0")))
	e.Provider = "Someone-Else"
	if _, _, ok := StartedOf(e); ok {
		t.Error("another provider's 4688")
	}
	e.Provider, e.ID = SecurityAudits, 4689
	if _, _, ok := StartedOf(e); ok {
		t.Error("another event")
	}
}

func TestWindowsOwn(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\Windows\System32\dllhost.exe`: true,
		`c:\windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\x.exe`: true,
		`C:\WindowsApps\x.exe`: false,
		`C:\Windows`:           false,
		`C:\Program Files\Mozilla Firefox\firefox.exe`: false,
	} {
		if WindowsOwn(p, `C:\Windows\`) != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
	if WindowsOwn(`C:\Windows\x.exe`, "") {
		t.Error("no folder")
	}
}

func TestStartedDays(t *testing.T) {
	g := NewGatherer(time.UTC)
	at := time.Date(2027, 3, 1, 23, 59, 59, 0, time.UTC)
	r := int64(100)
	started := func(at time.Time, program string, windows bool) bool {
		r++
		return g.Started(emp, at, program, windows, "Security", r)
	}
	started(at, `C:\Windows\System32\dllhost.exe`, true)
	started(at, `%USERPROFILE%\a.exe`, false)
	started(at, `%USERPROFILE%\a.exe`, false)
	started(at.Add(time.Second), `%USERPROFILE%\a.exe`, false) // the next day
	// An event read again (its record counted on its date already) isn't counted
	if g.Started(emp, at, `%USERPROFILE%\a.exe`, false, "Security", 102) || g.Started(emp, at, `x`, false, "Security", 50) {
		t.Fatal("counted twice")
	}
	if !g.Started(emp, at, `%USERPROFILE%\b.exe`, false, "Other", 1) { // another log's numbers
		t.Fatal("another log")
	}
	d := dayOf(t, g, "2027-03-01", emp)
	if len(d.Started) != 3 || d.Started[0] != (StartedProgram{`%USERPROFILE%\a.exe`, false, 2}) ||
		d.Started[2] != (StartedProgram{`C:\Windows\System32\dllhost.exe`, true, 1}) || d.ActiveMs != 0 ||
		d.Marks["Security"] != 103 || d.Marks["Other"] != 1 {
		t.Fatalf("%+v", d)
	}
	if n := dayOf(t, g, "2027-03-02", emp); len(n.Started) != 1 || n.Started[0].Count != 1 {
		t.Fatalf("%+v", n)
	}
	// Past MaxPrograms: other
	for i := range MaxPrograms + 3 {
		started(at, `C:\p`+string(rune('a'+i%26))+string(rune('a'+i/26)), false)
	}
	d = dayOf(t, g, "2027-03-01", emp)
	if len(d.Started) != MaxPrograms || d.OtherStarted != 6 {
		t.Fatalf("%d %d", len(d.Started), d.OtherStarted)
	}
	// Kept and taken back
	h := NewGatherer(time.UTC)
	h.Restore(g.Days("2027-03-01"))
	h.Restore(g.Days("2027-03-01"))
	rd := dayOf(t, h, "2027-03-01", emp)
	if len(rd.Started) != MaxPrograms || rd.OtherStarted != 2*6 {
		t.Fatalf("%d %d", len(rd.Started), rd.OtherStarted)
	}
	if rd.Started[0].Program != `%USERPROFILE%\a.exe` || rd.Started[0].Count != 4 {
		t.Fatalf("%+v", rd.Started[0])
	}
	// Taken back, the day's marks hold: an event of it read again isn't counted, a newer one is
	if rd.Marks["Security"] != d.Marks["Security"] || h.Started(emp, at, `y`, false, "Security", d.Marks["Security"]) ||
		!h.Started(emp, at, `y`, false, "Security", d.Marks["Security"]+1) {
		t.Fatalf("%+v", rd.Marks)
	}
	// Another date's marks are its own
	if !h.Started(emp, at.Add(48*time.Hour), `y`, false, "Security", 5) {
		t.Fatal("another date")
	}
	// The log made anew: its marks go, the days kept again
	h.Dirty()
	h.Renumbered("Security", 3)
	if len(h.Dirty()) == 0 || !h.Started(emp, at, `y`, false, "Security", 1) || dayOf(t, h, "2027-03-03", emp).Marks["Security"] != 0 {
		t.Fatal("renumbered")
	}
	if h.Started(emp, at, `y`, false, "Security", 1) {
		t.Fatal("counted twice after renumbered")
	}
	// Found made anew again (the bookmark not kept after the first time): the new log's own marks stay
	h.Renumbered("Security", 3)
	if h.Started(emp, at, `y`, false, "Security", 1) || !h.Started(emp, at, `y`, false, "Security", 2) {
		t.Fatal("the new log's marks dropped")
	}
	if !h.Started(emp, at, `z`, false, "Other", 10) || h.Started(emp, at, `z`, false, "Other", 10) {
		t.Fatal("another log's mark")
	}
	h.Forget("2027-03-03") // the date's marks go with its sums
	if !h.Started(emp, at, `z`, false, "Other", 10) {
		t.Fatal("forgotten")
	}
}

// A print as Windows 11 writes it (trial 57's shape): the document's name and the port aren't taken
const printed307 = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-PrintService' Guid='{747ef6fd-e535-4d16-b510-42c90f6873a1}'/><EventID>307</EventID><Version>0</Version><Level>4</Level><Task>26</Task><Opcode>11</Opcode><Keywords>0x4000000000000840</Keywords><TimeCreated SystemTime='2026-12-24T13:20:11.5127744Z'/><EventRecordID>9</EventRecordID><Correlation/><Execution ProcessID='3104' ThreadID='5212'/><Channel>Microsoft-Windows-PrintService/Operational</Channel><Computer>WM-TEST-PRO</Computer><Security UserID='S-1-5-21-1-2-3-1001'/></System><UserData><DocumentPrinted xmlns='http://manifests.microsoft.com/win/2005/08/windows/printing/spooler/core/events'><Param1>3</Param1><Param2>Drukuj dokument</Param2><Param3>emp1</Param3><Param4>\\WM-TEST-PRO</Param4><Param5>Microsoft Print to PDF</Param5><Param6>C:\Users\emp1\Documents\a.pdf</Param6><Param7>21514</Param7><Param8>%s</Param8></DocumentPrinted></UserData></Event>`

func TestPrintedOf(t *testing.T) {
	e, err := ParseEvent([]byte(strings.Replace(printed307, "%s", "2", 1)))
	if err != nil {
		t.Fatal(err)
	}
	sid, printer, pages, ok := PrintedOf(e)
	if !ok || sid != "S-1-5-21-1-2-3-1001" || printer != "Microsoft Print to PDF" || pages != 2 {
		t.Fatal(sid, printer, pages, ok)
	}
	// Pages not counted (none, or not a count): the job still counts
	for _, n := range []string{"", "-3", "x"} {
		e, _ = ParseEvent([]byte(strings.Replace(printed307, "%s", n, 1)))
		if _, _, pages, ok := PrintedOf(e); !ok || pages != 0 {
			t.Fatal(n, pages, ok)
		}
	}
	for name, change := range map[string]func(*Event){
		"another event":    func(e *Event) { e.ID = 805 },
		"another provider": func(e *Event) { e.Provider = "Someone-Else" },
		"no user":          func(e *Event) { e.User = "" },
		"no printer":       func(e *Event) { e.Data["Param5"] = " " },
	} {
		e, _ := ParseEvent([]byte(strings.Replace(printed307, "%s", "1", 1)))
		change(&e)
		if _, _, _, ok := PrintedOf(e); ok {
			t.Error(name)
		}
	}
	e, _ = ParseEvent([]byte(strings.Replace(printed307, "%s", "1", 1)))
	e.Data["Param5"] = strings.Repeat("p", 300) + "\x07"
	if _, printer, _, _ := PrintedOf(e); len([]rune(printer)) != MaxTitle || strings.ContainsRune(printer, 7) {
		t.Fatalf("%q", printer)
	}
}

func TestPrintedDays(t *testing.T) {
	g := NewGatherer(time.UTC)
	at := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	rec := int64(0)
	printed := func(at time.Time, printer string, pages int64) bool {
		rec++
		return g.Printed(emp, at, printer, pages, PrintLog, rec)
	}
	printed(at, "HP", 3)
	printed(at, "HP", 2)
	printed(at, "PDF", 9)
	printed(at, "Zero", -1)
	if g.Printed(emp, at, "HP", 3, PrintLog, 2) { // read again
		t.Fatal("counted twice")
	}
	d := dayOf(t, g, "2027-03-01", emp)
	if len(d.Prints) != 3 || d.Prints[0] != (PrintCount{"PDF", 1, 9}) || d.Prints[1] != (PrintCount{"HP", 2, 5}) ||
		d.Prints[2] != (PrintCount{"Zero", 1, 0}) {
		t.Fatalf("%+v", d.Prints)
	}
	for i := range MaxPrinters + 2 {
		printed(at, "q"+strconv.Itoa(i), 1)
	}
	d = dayOf(t, g, "2027-03-01", emp)
	if len(d.Prints) != MaxPrinters || d.OtherPrints != (PrintCount{Jobs: 5, Pages: 5}) {
		t.Fatalf("%d %+v", len(d.Prints), d.OtherPrints)
	}
	h := NewGatherer(time.UTC)
	h.Restore(g.Days("2027-03-01"))
	h.Restore(g.Days("2027-03-01"))
	r := dayOf(t, h, "2027-03-01", emp)
	if len(r.Prints) != MaxPrinters || r.OtherPrints != (PrintCount{Jobs: 10, Pages: 10}) ||
		r.Prints[0] != (PrintCount{"PDF", 2, 18}) {
		t.Fatalf("%d %+v %+v", len(r.Prints), r.OtherPrints, r.Prints[0])
	}
}

func TestPrintLogOwed(t *testing.T) {
	on, off := true, false
	for _, c := range []struct {
		f    *Found
		owed bool
	}{
		{nil, false},
		{&Found{}, false},              // the log not on the computer, or not read
		{&Found{PrintLog: &on}, false}, // an administrator's: left as it is
		{&Found{PrintLog: &off}, true},
	} {
		if s := (Sources{Found: c.f}); s.PrintLogOwed() != c.owed {
			t.Errorf("%+v: %v", c.f, !c.owed)
		}
	}
	at := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	c := PruneCleared([]time.Time{at, at.Add(time.Hour), at.Add(2 * time.Hour)}, at.Add(time.Hour))
	if len(c) != 2 || c[0] != at.Add(time.Hour) {
		t.Fatal(c)
	}
}

// woke1 is a return from hibernation as Windows wrote it (trial 69, the test machine).
const woke1 = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Power-Troubleshooter' Guid='{cdc05e28-c449-49c6-b9d2-88cf761644df}'/><EventID>1</EventID><Version>3</Version><Level>4</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2026-12-30T21:14:52.1601688Z'/><EventRecordID>2147</EventRecordID><Correlation ActivityID='{4eacc4e3-cd16-4340-bdb3-34786835ccb5}'/><Execution ProcessID='3432' ThreadID='896'/><Channel>System</Channel><Computer>WM-TEST-PRO</Computer><Security UserID='S-1-5-19'/></System><EventData><Data Name='SleepTime'>2026-12-30T21:12:01.2045454Z</Data><Data Name='WakeTime'>2026-12-30T21:14:45.0579949Z</Data><Data Name='SleepDuration'>15083</Data><Data Name='WakeDuration'>2162</Data><Data Name='DriverInitDuration'>1042</Data><Data Name='BiosInitDuration'>11636</Data><Data Name='HiberWriteDuration'>31468</Data><Data Name='HiberReadDuration'>38622</Data><Data Name='HiberPagesWritten'>194168</Data><Data Name='Attributes'>1979728129</Data><Data Name='TargetState'>5</Data><Data Name='EffectiveState'>5</Data><Data Name='WakeSourceType'>0</Data><Data Name='WakeSourceTextLength'>0</Data><Data Name='WakeSourceText'></Data><Data Name='WakeTimerOwnerLength'>0</Data><Data Name='WakeTimerContextLength'>0</Data><Data Name='NoMultiStageResumeReason'>0</Data><Data Name='WakeTimerOwner'></Data><Data Name='WakeTimerContext'></Data><Data Name='CheckpointDuration'>1171</Data></EventData></Event>`

func TestSleptOf(t *testing.T) {
	e, err := ParseEvent([]byte(woke1))
	if err != nil {
		t.Fatal(err)
	}
	from, to, hib, ok := SleptOf(e)
	if !ok || !hib || from.Format(time.RFC3339) != "2026-12-30T21:12:01Z" || to.Sub(from).Round(time.Second) != 164*time.Second {
		t.Fatal(from, to, hib, ok)
	}
	e.Data["TargetState"] = "4" // a sleep (S3)
	if _, _, hib, ok := SleptOf(e); !ok || hib {
		t.Fatal(hib, ok)
	}
	for name, change := range map[string]func(*Event){
		"another event":    func(e *Event) { e.ID = 2 },
		"another provider": func(e *Event) { e.Provider = "Microsoft-Windows-Kernel-Power" },
		"no sleep time":    func(e *Event) { e.Data["SleepTime"] = "" },
		"no wake time":     func(e *Event) { e.Data["WakeTime"] = "x" },
		"woke before":      func(e *Event) { e.Data["WakeTime"] = "2026-12-30T21:12:01Z" },
		"too long":         func(e *Event) { e.Data["SleepTime"] = "2026-10-01T00:00:00Z" },
	} {
		e, _ := ParseEvent([]byte(woke1))
		change(&e)
		if _, _, _, ok := SleptOf(e); ok {
			t.Error(name)
		}
	}
}

// report69 is a battery report's shape as the test machine gave it (trial 69), a battery added as laptops give it.
const report69 = "\xef\xbb\xbf" + `<?xml version="1.0" encoding="utf-8"?>
<?xml-stylesheet type='text/xsl' href='C:\battery-stylesheet.xsl'?>
<BatteryReport xmlns="http://schemas.microsoft.com/battery/2012">
  <ReportInformation>
    <ReportGuid>83d57152-afcf-40b1-8a8d-8889fe978d05</ReportGuid>
    <ReportVersion>1.1</ReportVersion>
    <ScanTime>2026-12-30T21:16:48Z</ScanTime>
    <LocalScanTime>2026-12-30T22:16:48</LocalScanTime>
  </ReportInformation>
  <SystemInformation><ComputerName>WM-TEST-PRO</ComputerName><PlatformRole>Desktop</PlatformRole></SystemInformation>
  <Batteries>
    <Battery><Id>DELL 0JWGP51</Id><Manufacturer>SMP</Manufacturer><SerialNumber>1234</SerialNumber><Chemistry>LiP</Chemistry><DesignCapacity>52003</DesignCapacity><FullChargeCapacity>48120</FullChargeCapacity><CycleCount>38</CycleCount></Battery>
  </Batteries>
  <RecentUsage>
    <UsageEntry Timestamp="2026-12-30T21:04:19Z" LocalTimestamp="2026-12-30T22:04:19" Duration="4668989702" Ac="1" EntryType="Active" ChargeCapacity="0" Discharge="0" FullChargeCapacity="0" IsNextOnBattery="0" />
    <UsageEntry Timestamp="2026-12-30T21:12:06Z" LocalTimestamp="2026-12-30T22:12:06" Duration="1931497150" Ac="1" EntryType="Suspend" ChargeCapacity="0" Discharge="0" FullChargeCapacity="0" IsNextOnBattery="0" />
    <UsageEntry Timestamp="2026-12-30T21:15:19Z" LocalTimestamp="2026-12-30T22:15:19" Duration="3000000000" Ac="0" EntryType="Active" ChargeCapacity="0" Discharge="0" FullChargeCapacity="0" IsNextOnBattery="0" />
    <UsageEntry Timestamp="2026-12-30T21:16:48Z" LocalTimestamp="2026-12-30T22:16:48" Duration="18446744073709236" Ac="1" EntryType="ReportGenerated" ChargeCapacity="0" Discharge="0" FullChargeCapacity="0" IsNextOnBattery="0" />
    <UsageEntry Timestamp="2026-12-30T21:00:00Z" LocalTimestamp="2026-12-30T22:00:00" Duration="x" Ac="1" EntryType="Active" />
  </RecentUsage>
</BatteryReport>`

func TestParseBatteryReport(t *testing.T) {
	r, err := ParseBatteryReport([]byte(report69))
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }
	want := []Stretch{
		{From: at("2026-12-30T21:04:19Z"), To: at("2026-12-30T21:04:19Z").Add(4668989702 * 100)},
		{From: at("2026-12-30T21:15:19Z"), To: at("2026-12-30T21:16:48Z"), OnBattery: true}, // up to the report's time
	}
	if !r.Scan.Equal(at("2026-12-30T21:16:48Z")) || !slices.EqualFunc(r.Stretches, want, func(a, b Stretch) bool {
		return a.From.Equal(b.From) && a.To.Equal(b.To) && a.OnBattery == b.OnBattery
	}) {
		t.Fatalf("%+v", r)
	}
	if len(r.Batteries) != 1 || r.Batteries[0] != (Battery{Name: "DELL 0JWGP51", DesignMWh: 52003, FullMWh: 48120, Cycles: 38}) {
		t.Fatalf("%+v", r.Batteries)
	}
	// Without a battery (the test machine's own), many batteries, a report not one
	if r, err := ParseBatteryReport([]byte(strings.Replace(report69, "<Battery>", "<X>", 1))); err == nil || len(r.Batteries) != 0 {
		t.Log("a report without its battery's element closed:", err)
	}
	none := report69[:strings.Index(report69, "<Batteries>")] + "<Batteries>\n  </Batteries>" + report69[strings.Index(report69, "</Batteries>")+len("</Batteries>"):]
	if r, err := ParseBatteryReport([]byte(none)); err != nil || len(r.Batteries) != 0 || len(r.Stretches) != 2 {
		t.Fatal(r, err)
	}
	one := report69[strings.Index(report69, "<Battery>"):strings.Index(report69, "</Batteries>")]
	many := strings.Replace(report69, one, strings.Repeat(one, MaxBatteries+2), 1)
	if r, err := ParseBatteryReport([]byte(many)); err != nil || len(r.Batteries) != MaxBatteries {
		t.Fatal(len(r.Batteries), err)
	}
	for _, bad := range []string{"", "<BatteryReport/>", strings.Replace(report69, "2026-12-30T21:16:48Z</ScanTime>", "x</ScanTime>", 1),
		strings.Repeat(" ", MaxReport+1)} {
		if _, err := ParseBatteryReport([]byte(bad)); err == nil {
			t.Errorf("read: %.40q", bad)
		}
	}
}

func TestClip(t *testing.T) {
	at := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	p := Periods{{From: at, To: at.Add(time.Hour)}, {From: at.Add(2 * time.Hour)}}
	got := p.Clip(at.Add(-time.Hour), at.Add(3*time.Hour))
	want := []Period{{From: at, To: at.Add(time.Hour)}, {From: at.Add(2 * time.Hour), To: at.Add(3 * time.Hour)}}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
	if got := p.Clip(at.Add(30*time.Minute), at.Add(90*time.Minute)); !slices.Equal(got, []Period{{From: at.Add(30 * time.Minute), To: at.Add(time.Hour)}}) {
		t.Fatal(got)
	}
	if got := p.Clip(at.Add(10*time.Minute), at.Add(20*time.Minute)); !slices.Equal(got, []Period{{From: at.Add(10 * time.Minute), To: at.Add(20 * time.Minute)}}) {
		t.Fatal(got) // within a closed period: up to its own end
	}
	if got := p.Clip(at.Add(time.Hour), at.Add(2*time.Hour)); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestPowerDays(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	g := NewGatherer(loc)
	mid := time.Date(2027, 3, 2, 0, 0, 0, 0, loc)
	// A sleep across midnight: counted on its wake's day, its time on both
	g.Slept(mid.Add(2*time.Hour), []Period{{From: mid.Add(-time.Hour), To: mid.Add(2 * time.Hour)}}, false, SystemLog, 10)
	g.Slept(mid.Add(2*time.Hour), []Period{{From: mid.Add(-time.Hour), To: mid.Add(2 * time.Hour)}}, false, SystemLog, 10) // read again
	g.Slept(mid.Add(5*time.Hour), []Period{{From: mid.Add(4 * time.Hour), To: mid.Add(4*time.Hour + 30*time.Minute)},
		{From: mid.Add(4*time.Hour + 40*time.Minute), To: mid.Add(5 * time.Hour)}}, true, SystemLog, 11) // two spans gathered
	g.Slept(mid.Add(6*time.Hour), nil, true, SystemLog, 12) // none of it gathered
	power := func(date string) Power {
		for _, d := range g.Days(date) {
			if d.Employee == Computer && d.Power != nil {
				return *d.Power
			}
		}
		return Power{}
	}
	if p := power("2027-03-01"); p.Sleeps != 0 || p.SleptMs != time.Hour.Milliseconds() {
		t.Fatalf("%+v", p)
	}
	if p := power("2027-03-02"); p.Sleeps != 1 || p.Hibernations != 2 || p.SleptMs != (2*time.Hour+50*time.Minute).Milliseconds() {
		t.Fatalf("%+v", p)
	}
	// A sleep read again after the wake's day was kept but not the day before: the day before counts it, once
	h := NewGatherer(loc)
	h.Restore([]Day{{Date: "2027-03-02", Employee: Computer, Marks: map[string]int64{SystemLog: 10}, Power: &Power{Sleeps: 1}}})
	h.Slept(mid.Add(2*time.Hour), []Period{{From: mid.Add(-time.Hour), To: mid.Add(2 * time.Hour)}}, false, SystemLog, 10)
	if d := h.Days("2027-03-02"); d[0].Power.Sleeps != 1 || d[0].Power.SleptMs != 0 {
		t.Fatalf("%+v", d[0].Power)
	}
	if d := h.Days("2027-03-01"); len(d) != 1 || d[0].Power.SleptMs != time.Hour.Milliseconds() || d[0].Power.Sleeps != 0 {
		t.Fatalf("%+v", d)
	}
	// The report's stretches, read again and longer: counted once, on battery and on the mains apart
	g.Powered(mid.Add(8*time.Hour), mid.Add(9*time.Hour), false)
	g.Powered(mid.Add(8*time.Hour), mid.Add(9*time.Hour+10*time.Minute), false) // the same stretch, longer
	g.Powered(mid.Add(9*time.Hour+10*time.Minute), mid.Add(9*time.Hour+40*time.Minute), true)
	g.Powered(mid.Add(-30*time.Minute), mid.Add(30*time.Minute), false) // across midnight, the day before new
	if p := power("2027-03-02"); p.OnMainsMs != (70*time.Minute).Milliseconds() || p.OnBatteryMs != (30*time.Minute).Milliseconds() {
		t.Fatalf("%+v", p)
	}
	if p := power("2027-03-01"); p.OnMainsMs != (30 * time.Minute).Milliseconds() {
		t.Fatalf("%+v", p)
	}
	// The batteries: the day's last report's
	g.Batteries(mid.Add(9*time.Hour), []Battery{{Name: "A", FullMWh: 1}})
	g.Batteries(mid.Add(10*time.Hour), []Battery{{Name: "A", FullMWh: 2}})
	if p := power("2027-03-02"); len(p.Batteries) != 1 || p.Batteries[0].FullMWh != 2 {
		t.Fatalf("%+v", p)
	}
	// Kept and taken back: the same sums, the marks too (a stretch read again counts nothing)
	k := NewGatherer(loc)
	k.Restore(g.Days("2027-03-02"))
	k.Powered(mid.Add(8*time.Hour), mid.Add(9*time.Hour+40*time.Minute), false)
	k.Slept(mid.Add(5*time.Hour), []Period{{From: mid.Add(4 * time.Hour), To: mid.Add(5 * time.Hour)}}, true, SystemLog, 11)
	if d := k.Days("2027-03-02"); len(d) != 1 || d[0].Power.Batteries == nil || d[0].Power.OnMainsMs != (70*time.Minute).Milliseconds() ||
		d[0].Power.Hibernations != 2 || d[0].Power.Sleeps != 1 || d[0].Power.SleptMs != (2*time.Hour+50*time.Minute).Milliseconds() ||
		d[0].Power.OnBatteryMs != (30*time.Minute).Milliseconds() {
		t.Fatalf("%+v", d[0].Power)
	}
}

// TestPowerDaysZones splits by days in zones whose change skips midnight, or repeats an hour.
func TestPowerDaysZones(t *testing.T) {
	for _, c := range []struct {
		zone string
		at   time.Time // a little before the change's day
	}{
		{"Atlantic/Azores", time.Date(2024, 3, 30, 22, 0, 0, 0, time.UTC)},  // 00:00 to 01:00 on 31 March
		{"America/Santiago", time.Date(2024, 9, 8, 1, 0, 0, 0, time.UTC)},   // 00:00 to 01:00 on 8 September
		{"America/Havana", time.Date(2024, 3, 10, 2, 0, 0, 0, time.UTC)},    // 00:00 to 01:00 on 10 March
		{"Europe/Warsaw", time.Date(2024, 10, 26, 20, 0, 0, 0, time.UTC)},   // 03:00 to 02:00 on 27 October
		{"Atlantic/Azores", time.Date(2024, 10, 26, 22, 0, 0, 0, time.UTC)}, // 01:00 to 00:00 on 27 October
	} {
		loc, err := time.LoadLocation(c.zone)
		if err != nil {
			t.Fatal(err)
		}
		g := NewGatherer(loc)
		done := make(chan struct{})
		go func() {
			defer close(done)
			g.Powered(c.at, c.at.Add(6*time.Hour), false)
			g.Slept(c.at.Add(6*time.Hour), []Period{{From: c.at, To: c.at.Add(6 * time.Hour)}}, false, SystemLog, 1)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the days not split", c.zone)
		}
		var mains, slept int64
		dates := g.Dates()
		for _, date := range dates {
			for _, d := range g.Days(date) {
				mains += d.Power.OnMainsMs
				slept += d.Power.SleptMs
			}
		}
		if mains != (6*time.Hour).Milliseconds() || slept != mains || len(dates) != 2 {
			t.Errorf("%s: %v, %d %d", c.zone, dates, mains, slept)
		}
	}
}

func TestFastStartup(t *testing.T) {
	boot := func(provider string, id uint32, typ string) Event {
		return Event{ID: id, Provider: provider, Data: map[string]string{"BootType": typ}}
	}
	if !FastStartup(boot(BootProvider, EventBoot, "1")) {
		t.Fatal("Fast Startup's boot")
	}
	for _, e := range []Event{boot(BootProvider, EventBoot, "2"), boot(BootProvider, EventBoot, "0"), boot(BootProvider, 28, "1"),
		boot("Someone-Else", EventBoot, "1")} {
		if FastStartup(e) {
			t.Errorf("%+v", e)
		}
	}
}

func TestSrumProgram(t *testing.T) {
	devices := map[string]string{`\device\harddiskvolume3`: "C:", `\device\harddiskvolume4`: "D:"}
	for in, want := range map[string]string{
		`\device\harddiskvolume3\program files\mozilla firefox\firefox.exe`: `C:\program files\mozilla firefox\firefox.exe`,
		`\Device\HarddiskVolume4\tools\x.exe`:                               `D:\tools\x.exe`,
		`\device\harddiskvolume9\y.exe`:                                     `\device\harddiskvolume9\y.exe`, // no drive
		`C:\Windows\explorer.exe`:                                           `C:\Windows\explorer.exe`,
	} {
		if got, ok := SrumProgram(in, devices); !ok || got != want {
			t.Errorf("%s: %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"DoSvc", "wuauserv", "Microsoft.WindowsStore_8wekyb3d8bbwe", `\device\harddiskvolume3`, "", "C:"} {
		if got, ok := SrumProgram(in, devices); ok {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got, _ := SrumProgram(`C:\`+strings.Repeat("a", 400), devices); len([]rune(got)) != MaxTitle {
		t.Fatal(len(got))
	}
	if got, _ := SrumProgram(`\device\harddiskvolume3\`+strings.Repeat("a", 400), devices); len([]rune(got)) != MaxTitle || !strings.HasPrefix(got, `C:\a`) {
		t.Fatal(len(got))
	}
}

func TestOLEDate(t *testing.T) {
	if got := OLEDate(46021.5); !got.Equal(time.Date(2025, 12, 30, 12, 0, 0, 0, time.UTC)) {
		t.Fatal(got)
	}
	for _, d := range []float64{-1, 3e6, math.NaN()} {
		if !OLEDate(d).IsZero() {
			t.Error(d)
		}
	}
}

func TestNetworked(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	g := NewGatherer(loc)
	h := func(n int) time.Time {
		return time.Date(2027, 3, 1, 22, 0, 0, 0, time.UTC).Add(time.Duration(n) * time.Hour)
	}
	rows := []NetworkRow{
		{At: h(0), Employee: "e1", Program: `C:\a.exe`, Sent: 10, Recv: 100}, // 23:00 at the computer: 1 March
		{At: h(0), Employee: "e1", Program: `C:\b.exe`, Sent: 1, Recv: 2},
		{At: h(1), Employee: "e1", Program: `C:\a.exe`, Sent: 5, Recv: 50}, // 00:00 at the computer: 2 March
		{At: h(1), Employee: "e2", Program: `C:\a.exe`, Sent: 7, Recv: 70},
		{At: h(1), Employee: "e2", Program: `C:\bad.exe`, Sent: -1, Recv: 5}, // not a count
	}
	g.Networked(rows)
	// Read again, with the next hour's rows written since: only those counted
	g.Networked(append(slices.Clone(rows), NetworkRow{At: h(2), Employee: "e1", Program: `C:\a.exe`, Sent: 1, Recv: 1}))
	net := func(date, emp string) []NetworkUse {
		for _, d := range g.Days(date) {
			if d.Employee == emp {
				return d.Network
			}
		}
		return nil
	}
	if n := net("2027-03-01", "e1"); len(n) != 2 || n[0] != (NetworkUse{`C:\a.exe`, 10, 100}) || n[1] != (NetworkUse{`C:\b.exe`, 1, 2}) {
		t.Fatalf("%+v", n)
	}
	if n := net("2027-03-02", "e1"); len(n) != 1 || n[0] != (NetworkUse{`C:\a.exe`, 6, 51}) {
		t.Fatalf("%+v", n)
	}
	if n := net("2027-03-02", "e2"); len(n) != 1 || n[0] != (NetworkUse{`C:\a.exe`, 7, 70}) {
		t.Fatalf("%+v", n)
	}
	// Kept and taken back: the marks with them, a read again counts nothing
	k := NewGatherer(loc)
	k.Restore(append(g.Days("2027-03-01"), g.Days("2027-03-02")...))
	k.Networked(rows)
	if d := k.Days("2027-03-02"); len(d) != 2 || d[0].Network[0] != (NetworkUse{`C:\a.exe`, 6, 51}) {
		t.Fatalf("%+v", d)
	}
	// Beyond MaxPrograms: other
	var many []NetworkRow
	for i := range MaxPrograms + 3 {
		many = append(many, NetworkRow{At: h(10), Employee: "e3", Program: fmt.Sprintf(`C:\p%d.exe`, i), Sent: 1, Recv: 2})
	}
	g.Networked(many)
	for _, d := range g.Days("2027-03-02") {
		if d.Employee == "e3" && (len(d.Network) != MaxPrograms || d.OtherNetwork != (NetworkUse{"", 3, 6})) {
			t.Fatalf("%d %+v", len(d.Network), d.OtherNetwork)
		}
	}
	r := NewGatherer(loc)
	r.Restore(g.Days("2027-03-02"))
	for _, d := range r.Days("2027-03-02") {
		if d.Employee == "e3" && d.OtherNetwork != (NetworkUse{"", 3, 6}) {
			t.Fatalf("%+v", d.OtherNetwork)
		}
	}
}

func TestNetworkDue(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	at := func(d, h int) time.Time { return time.Date(2027, 3, d, h, 0, 0, 0, loc) }
	var s Sources
	if s.NetworkDue(at(2, 12)) {
		t.Fatal("no periods: due")
	}
	s.Periods = Periods{{From: at(1, 9)}}
	// On: the target is the computer's midnight, from 04:00
	if s.NetworkDue(at(1, 23)) || s.NetworkDue(at(2, 3)) || !s.NetworkDue(at(2, 4)) {
		t.Fatal("on: the first read")
	}
	if got := s.NetworkTarget(at(2, 5)); !got.Equal(at(2, 0)) {
		t.Fatal(got)
	}
	// Tries: NetworkRetry apart, at most NetworkTries toward a target, anew toward the next
	s.NetworkTry(at(2, 4))
	if s.NetworkDue(at(2, 4).Add(30*time.Minute)) || !s.NetworkDue(at(2, 5)) {
		t.Fatal("the retry")
	}
	s.NetworkTry(at(2, 5))
	s.NetworkTry(at(2, 6))
	if s.NetworkTries != 3 || s.NetworkDue(at(2, 9)) || !s.NetworkDue(at(3, 4)) {
		t.Fatal("the tries", s.NetworkTries)
	}
	s.NetworkTry(at(3, 4))
	if s.NetworkTries != 1 || !s.NetworkFor.Equal(at(3, 0)) {
		t.Fatal("anew", s.NetworkTries, s.NetworkFor)
	}
	// Decided up to the target: not due till the next midnight's 04:00
	s.NetworkTo = at(3, 0).Add(time.Minute)
	if s.NetworkDue(at(3, 5)) || s.NetworkDue(at(4, 3)) || !s.NetworkDue(at(4, 4)) {
		t.Fatal("decided")
	}
	// Off: the target is the period's end, however long the computer was off after it
	s.Periods.Turn(false, at(4, 18))
	if got := s.NetworkTarget(at(7, 8)); !got.Equal(at(4, 18)) {
		t.Fatal(got)
	}
	if s.NetworkDue(at(4, 19)) || !s.NetworkDue(at(7, 8)) {
		t.Fatal("off: the end's rows")
	}
	s.NetworkTo = at(4, 18)
	if s.NetworkDue(at(7, 8)) || s.NetworkDue(at(20, 8)) {
		t.Fatal("off: decided")
	}
	// The floor: none before the periods
	s = Sources{Periods: Periods{{From: at(5, 10)}}}
	if !s.NetworkFloor().Equal(at(5, 10)) || s.NetworkDue(at(5, 12)) || !s.NetworkDue(at(6, 4)) {
		t.Fatal("the floor", s.NetworkFloor())
	}
	s.NetworkTo = at(5, 23)
	if !s.NetworkFloor().Equal(at(5, 23)) {
		t.Fatal("the floor", s.NetworkFloor())
	}
}

func TestNetworkCounts(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	at := func(d, h, m int) time.Time { return time.Date(2027, 3, d, h, m, 0, 0, loc) }
	s := Sources{Periods: Periods{{From: at(1, 9, 0), To: at(1, 17, 0)}, {From: at(2, 9, 0)}}, NetworkTo: at(1, 12, 0)}
	cut, kept := at(2, 12, 0), at(1, 0, 0)
	for _, c := range []struct {
		at   time.Time
		want bool
	}{
		{at(1, 11, 0), false},  // before the floor
		{at(1, 12, 0), false},  // at it: decided
		{at(1, 13, 0), true},   // its hour in the period
		{at(1, 16, 59), true},  // likewise
		{at(1, 17, 30), false}, // after the end
		{at(2, 9, 30), false},  // its hour partly before the period
		{at(2, 10, 0), true},   // its hour in it
		{at(2, 12, 0), true},   // at the cut
		{at(2, 12, 1), false},  // after it: the next read's
	} {
		if got := s.NetworkCounts(c.at, cut, kept); got != c.want {
			t.Errorf("%s: %v", c.at, got)
		}
	}
	if s.NetworkCounts(at(1, 13, 0), cut, at(2, 0, 0)) {
		t.Error("before the days kept")
	}
}

func TestNetworkCut(t *testing.T) {
	at := time.Date(2027, 3, 2, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		newest, over time.Time
		noTable      bool
		want         time.Time
	}{
		{at.Add(-time.Hour), time.Time{}, false, at.Add(-3 * time.Hour)},                             // the newest but the margin
		{at.Add(30 * time.Minute), time.Time{}, false, at.Add(-2 * time.Hour)},                       // at most the copy's time
		{time.Time{}, time.Time{}, true, at.Add(-2 * time.Hour)},                                     // no table
		{at.Add(-time.Hour), at.Add(-5 * time.Hour), false, at.Add(-5*time.Hour - time.Millisecond)}, // the rows not kept
		{at.Add(-time.Hour), at.Add(-2 * time.Hour), false, at.Add(-3 * time.Hour)},                  // they after the cut
	} {
		if got := NetworkCut(at, c.newest, c.over, c.noTable); !got.Equal(c.want) {
			t.Errorf("%+v: %s", c, got)
		}
	}
}
