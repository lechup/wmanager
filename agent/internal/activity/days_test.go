package activity

import (
	"fmt"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"
)

const emp = "0123456789abcdef0123456789abcdef"

var notepad = Sample{Idle: 1000, Program: `C:\Windows\notepad.exe`, Name: "Notepad"}

func warsaw(t *testing.T) *time.Location {
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func TestParseSample(t *testing.T) {
	good := `{"idle":1200,"program":"C:\\Program Files\\Mozilla Firefox\\firefox.exe","name":"Firefox","kind":"","title":"Example Domain","app":""}`
	s, err := ParseSample([]byte(good))
	if err != nil || s.Title != "Example Domain" || s.Idle != 1200 {
		t.Fatalf("%+v %v", s, err)
	}
	for name, line := range map[string]string{
		"another member":        `{"idle":1,"program":"a.exe","name":"","kind":"","title":"","app":"","keys":"x"}`,
		"two values":            `{"idle":1,"program":"a.exe"} {"idle":2}`,
		"a title of no browser": `{"idle":1,"program":"C:\\x\\notepad.exe","title":"secret.txt"}`,
		"an app of no browser":  `{"idle":1,"program":"C:\\x\\notepad.exe","app":"x"}`,
		"a title and an app":    `{"idle":1,"program":"C:\\x\\msedge.exe","title":"a","app":"b"}`,
		"no program, no kind":   `{"idle":1}`,
		"a kind with a program": `{"idle":1,"program":"a.exe","kind":"store"}`,
		"a kind unknown":        `{"idle":1,"kind":"screen"}`,
		"idle below 0":          `{"idle":-1,"program":"a.exe"}`,
		"a control character":   `{"idle":1,"program":"a.exe","name":"a\u0007b"}`,
		"a title too long":      `{"idle":1,"program":"firefox.exe","title":"` + strings.Repeat("x", MaxTitle+1) + `"}`,
		"a line too long":       `{"idle":1,"program":"` + strings.Repeat("x", MaxLine) + `"}`,
		"not JSON":              `idle=1`,
		"a string for the idle": `{"idle":"1","program":"a.exe"}`,
	} {
		if _, err := ParseSample([]byte(line)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, err := ParseSample([]byte(`{"idle":0,"kind":"none"}`)); err != nil {
		t.Errorf("no foreground window: %v", err)
	}
}

func TestTakeCountsTheTimeSinceTheLast(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, loc)
	if !g.Take(1, emp, false, at, notepad) {
		t.Fatal("the first sample dropped")
	}
	for i := 1; i <= 12; i++ { // a minute, a sample each 5 seconds
		g.Take(1, emp, false, at.Add(time.Duration(i)*Step), notepad)
	}
	d := g.Days("2027-03-01")
	if len(d) != 1 || d[0].ActiveMs != 60000 || d[0].HoursMs[9] != 60000 || len(d[0].Programs) != 1 ||
		d[0].Programs[0].Ms != 60000 || d[0].Programs[0].Name != "Notepad" {
		t.Fatalf("%+v", d)
	}
}

func TestTakeCantBeFedFaster(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, loc)
	taken := 0
	for i := range 600 { // a sample each 100 ms for a minute
		if g.Take(1, emp, false, at.Add(time.Duration(i)*100*time.Millisecond), notepad) {
			taken++
		}
	}
	d := g.Days("2027-03-01")
	if taken > 16 || d[0].ActiveMs > 60000 {
		t.Fatalf("%d taken, %d ms counted in a minute", taken, d[0].ActiveMs)
	}
	// A gap counts at most one step: the helper stopped for an hour isn't an hour active
	g.Take(1, emp, false, at.Add(2*time.Hour), notepad)
	if got := g.Days("2027-03-01")[0].ActiveMs; got > 60000+Step.Milliseconds() {
		t.Fatalf("%d ms after a gap", got)
	}
}

func TestTakeInactive(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, loc)
	idle := notepad
	idle.Idle = ActiveIdle // a minute without input
	g.Take(1, emp, false, at, notepad)
	g.Take(1, emp, false, at.Add(Step), idle)
	g.Take(1, emp, true, at.Add(2*Step), notepad) // locked
	g.Take(1, emp, false, at.Add(3*Step), notepad)
	if got := g.Days("2027-03-01")[0].ActiveMs; got != Step.Milliseconds() {
		t.Fatalf("%d ms, want one step", got)
	}
}

func TestTakeSessionsApart(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, loc)
	other := "fedcba9876543210fedcba9876543210"
	g.Take(1, emp, false, at, notepad)
	g.Take(2, other, false, at.Add(time.Second), notepad)
	g.Take(1, emp, false, at.Add(Step), notepad)
	g.Take(2, other, false, at.Add(time.Second+Step), notepad)
	// The session given to another employee (signed out, another signed in): no time before its first sample
	g.Take(1, other, false, at.Add(2*Step), notepad)
	g.Ended(2)
	g.Take(2, other, false, at.Add(time.Second+2*Step), notepad)
	d := g.Days("2027-03-01")
	if len(d) != 2 || d[0].Employee != emp || d[0].ActiveMs != 5000 || d[1].ActiveMs != 5000 {
		t.Fatalf("%+v", d)
	}
}

func TestSplitAtHourAndMidnight(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	at := time.Date(2027, 3, 1, 23, 59, 58, 0, loc)
	g.Take(1, emp, false, at, notepad)
	g.Take(1, emp, false, at.Add(Step), notepad)
	a, b := g.Days("2027-03-01"), g.Days("2027-03-02")
	if len(a) != 1 || len(b) != 1 || a[0].HoursMs[23] != 2000 || b[0].HoursMs[0] != 3000 ||
		fmt.Sprint(g.Dates()) != "[2027-03-01 2027-03-02]" {
		t.Fatalf("%+v %+v", a, b)
	}
	// The night the clocks go forward (02:00 is 03:00): the hours by the clock
	g = NewGatherer(loc)
	at = time.Date(2027, 3, 28, 1, 59, 58, 0, loc)
	g.Take(1, emp, false, at, notepad)
	g.Take(1, emp, false, at.Add(Step), notepad)
	d := g.Days("2027-03-28")[0]
	if d.HoursMs[1] != 2000 || d.HoursMs[3] != 3000 || d.ActiveMs != 5000 {
		t.Fatalf("%+v", d.HoursMs)
	}
}

func TestTitlesAndLimits(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, loc)
	page := func(i int) Sample {
		return Sample{Idle: 100, Program: firefoxExe, Name: "Firefox", Title: fmt.Sprintf("page %d", i)}
	}
	g.Take(1, emp, false, at, page(0))
	for i := 1; i <= MaxTitles+10; i++ {
		g.Take(1, emp, false, at.Add(time.Duration(i)*Step), page(i))
	}
	d := g.Days("2027-03-01")[0]
	if len(d.Titles) != MaxTitles || d.OtherTitles != 10*Step.Milliseconds() || d.Titles[0].Browser != "firefox.exe" {
		t.Fatalf("%d titles, %d ms other, %+v", len(d.Titles), d.OtherTitles, d.Titles[0])
	}
	g = NewGatherer(loc)
	prog := func(i int) Sample { return Sample{Idle: 100, Program: fmt.Sprintf(`C:\p\%d.exe`, i)} }
	g.Take(1, emp, false, at, prog(0))
	for i := 1; i <= MaxPrograms+3; i++ {
		g.Take(1, emp, false, at.Add(time.Duration(i)*Step), prog(i))
	}
	d = g.Days("2027-03-01")[0]
	if len(d.Programs) != MaxPrograms || d.OtherPrograms != 3*Step.Milliseconds() {
		t.Fatalf("%d programs, %d ms other", len(d.Programs), d.OtherPrograms)
	}
}

func TestNotGatheredAndRestore(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, loc)
	g.NotGathered(emp, at.Add(90*time.Second), 90*time.Second)
	g.NotGathered(emp, at, -time.Second) // nothing
	g.NotGathered(emp, at, 48*time.Hour) // at most an hour
	g.NotGathered(emp, at, -time.Second)
	g.Take(1, emp, false, at, notepad)
	g.Take(1, emp, false, at.Add(Step), Sample{Idle: 1, Program: edgeExe, Title: "Example Domain"})
	days := g.Days("2027-03-01")
	h := NewGatherer(loc)
	h.Restore(days)
	h.Restore(days) // added to what is there
	d := h.Days("2027-03-01")[0]
	if d.NotGathered != 2*(90000+3600000) || d.ActiveMs != 10000 || d.Titles[0].Ms != 10000 || d.Programs[0].Ms != 10000 {
		t.Fatalf("%+v", d)
	}
	h.Forget("2027-03-02")
	if len(h.Dates()) != 0 {
		t.Fatal("not forgotten")
	}
}

func TestUserPath(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Users\jan\AppData\Local\Programs\x.exe`: `%USERPROFILE%\AppData\Local\Programs\x.exe`,
		`c:\users\JAN\x.exe`:                        `%USERPROFILE%\x.exe`,
		`C:\Users\janek\x.exe`:                      `C:\Users\janek\x.exe`,
		`C:\Windows\notepad.exe`:                    `C:\Windows\notepad.exe`,
		`C:\Users\jan`:                              `C:\Users\jan`,
	} {
		if got := UserPath(in, `C:\Users\jan\`); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestStore(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	day := Day{Date: "2027-03-01", Employee: emp, ActiveMs: 5}
	if err := st.Save("2027-03-01", []Day{day}); err != nil {
		t.Fatal(err)
	}
	if err := st.Save("2027-02-10", []Day{{Date: "2027-02-10", Employee: emp}}); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load("2027-03-01")
	if err != nil || len(got) != 1 || got[0].ActiveMs != 5 {
		t.Fatalf("%+v %v", got, err)
	}
	if none, err := st.Load("2027-01-01"); none != nil || err != nil {
		t.Fatalf("%+v %v", none, err)
	}
	if err := st.Save("2027-3-1", nil); err == nil {
		t.Error("a date not of its form taken")
	}
	if err := st.Prune("2027-03-01"); err != nil {
		t.Fatal(err)
	}
	if dates, _ := st.Dates(); fmt.Sprint(dates) != "[2027-03-01]" {
		t.Fatalf("after the prune: %v", dates)
	}
}

// The wall clock stepped while the monotonic one ran on (w32time after a dead battery, a machine resumed): the time
// that passed is the monotonic clock's, the hours the wall clock's
func TestTakeClockSteps(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	g.elapsed = func(_, _ time.Time) time.Duration { return Step } // 5 s by the monotonic clock
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, loc)
	g.Take(1, emp, false, at, notepad)
	g.Take(1, emp, false, at.Add(3*time.Hour), notepad) // the wall clock 3 hours on
	d := g.Days("2027-03-01")
	if len(d) != 1 || d[0].ActiveMs != Step.Milliseconds() || d[0].HoursMs[11] != Step.Milliseconds() {
		t.Fatalf("across a clock set 3 hours on: %+v", d)
	}
	// Set back an hour (no monotonic reading): the samples go on being taken, counting from then on
	g = NewGatherer(loc)
	g.Take(1, emp, false, at, notepad)
	back := at.Add(-time.Hour)
	taken := 0
	for i := 1; i <= 12; i++ {
		if g.Take(1, emp, false, back.Add(time.Duration(i)*Step), notepad) {
			taken++
		}
	}
	if d := g.Days("2027-03-01"); taken != 12 || d[0].ActiveMs != 11*Step.Milliseconds() {
		t.Fatalf("after the clock set back: %d taken, %+v", taken, d)
	}
}

// One employee's two sessions with a helper each count no more than the time that passed
func TestTakeOneEmployeeTwoSessions(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, loc)
	for i := 0; i <= 12; i++ {
		g.Take(1, emp, false, at.Add(time.Duration(i)*Step), notepad)
		g.Take(2, emp, false, at.Add(time.Duration(i)*Step+time.Second), notepad)
	}
	if got := g.Days("2027-03-01")[0].ActiveMs; got > 61000 {
		t.Fatalf("%d ms in a minute and a second", got)
	}
}

// The night the clocks go back (03:00 is 02:00 again): the repeated hour counts in hour 2
func TestSplitAutumn(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	at := time.Date(2027, 10, 31, 1, 0, 0, 0, time.UTC) // 02:00 CET, the second 02:00 by the clock
	g.Take(1, emp, false, at.Add(-Step), notepad)
	g.Take(1, emp, false, at, notepad)
	g.Take(1, emp, false, at.Add(Step), notepad)
	d := g.Days("2027-10-31")[0]
	if d.ActiveMs != 10000 || d.HoursMs[2] != 10000 {
		t.Fatalf("%+v", d.HoursMs)
	}
}
