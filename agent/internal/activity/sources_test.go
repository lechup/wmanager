package activity

import (
	"strconv"
	"strings"
	"testing"
	"time"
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
