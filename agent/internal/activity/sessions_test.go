package activity

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const other = "fedcba9876543210fedcba9876543210"

func line(t *testing.T, s Sample) []byte {
	t.Helper()
	b := s.Line()
	if _, err := ParseSample(b); err != nil {
		t.Fatalf("the helper's line %s: %v", b, err)
	}
	return b
}

func dayOf(t *testing.T, g *Gatherer, date, employee string) Day {
	t.Helper()
	for _, d := range g.Days(date) {
		if d.Employee == employee {
			return d
		}
	}
	return Day{}
}

// A helper starts in each active session of an employee's, its samples summed; none in another account's or a
// disconnected session
func TestSessionsStart(t *testing.T) {
	loc := warsaw(t)
	g := NewGatherer(loc)
	ss := NewSessions(g)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, loc)
	list := []Session{{ID: 1, Logon: 10, Active: true, Employee: emp, Profile: `C:\Users\jan`},
		{ID: 2, Logon: 20, Active: true}, {ID: 3, Logon: 30, Employee: other}}
	starts := ss.Look(at, list)
	if len(starts) != 1 || starts[0].ID != 1 {
		t.Fatalf("started %+v", starts)
	}
	if again := ss.Look(at.Add(time.Second), list); len(again) != 0 {
		t.Fatalf("started again while running: %+v", again)
	}
	mine := Sample{Idle: 100, Program: `C:\Users\jan\AppData\Local\Programs\x\x.exe`, Name: "X"}
	for i := 0; i <= 12; i++ {
		if err := ss.Line(starts[0], line(t, mine), at.Add(time.Duration(i)*Step+time.Second), false); err != nil {
			t.Fatal(err)
		}
	}
	d := dayOf(t, g, "2027-03-01", emp)
	if d.ActiveMs != 60000 || len(d.Programs) != 1 || d.Programs[0].Program != `%USERPROFILE%\AppData\Local\Programs\x\x.exe` {
		t.Fatalf("%+v", d)
	}
	if d.NotGathered != 0 {
		t.Fatalf("not gathered %d", d.NotGathered)
	}
}

// A helper that ends with its session's sign-out, or started into a session being closed, isn't started into it
// again; a sign-in into the same ID is another session
func TestSessionsClosing(t *testing.T) {
	for _, code := range []uint32{ExitSignedOut, ExitClosing} {
		g := NewGatherer(time.UTC)
		ss := NewSessions(g)
		at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
		list := []Session{{ID: 1, Logon: 10, Active: true, Employee: emp}}
		st := ss.Look(at, list)
		if wait := ss.Ended(st[0], code, at.Add(time.Second)); wait != 0 {
			t.Fatalf("%#x: a wait %s", code, wait)
		}
		for i := 1; i <= 4; i++ {
			if again := ss.Look(at.Add(time.Duration(i)*LookEvery), list); len(again) != 0 {
				t.Fatalf("%#x: started into a session being closed", code)
			}
		}
		if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 0 {
			t.Fatalf("%#x: a session being closed counted not gathered: %+v", code, d)
		}
		list[0].Logon = 11
		if again := ss.Look(at.Add(5*LookEvery), list); len(again) != 1 {
			t.Fatalf("%#x: not started at another sign-in", code)
		}
	}
}

// A helper that ends otherwise starts again after its wait, twice as long each time, from the first again after it
// ran 10 minutes; the time without it counts as not gathered
func TestSessionsRestart(t *testing.T) {
	g := NewGatherer(time.UTC)
	ss := NewSessions(g)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	list := []Session{{ID: 1, Logon: 10, Active: true, Employee: emp}}
	st := ss.Look(at, list)[0]
	var waits []time.Duration
	for range 8 {
		wait := ss.Ended(st, 1, at)
		waits = append(waits, wait)
		if again := ss.Look(at.Add(wait-time.Second), list); len(again) != 0 {
			t.Fatalf("started before its wait %s", wait)
		}
		at = at.Add(wait)
		again := ss.Look(at, list)
		if len(again) != 1 {
			t.Fatalf("not started after its wait %s", wait)
		}
		st = again[0]
	}
	if got := fmt.Sprint(waits); got != "[5s 10s 20s 40s 1m20s 2m40s 5m0s 5m0s]" {
		t.Fatalf("the waits %s", got)
	}
	if wait := ss.Ended(st, 1, at.Add(RanLong)); wait != FirstWait {
		t.Fatalf("after 10 minutes run: %s", wait)
	}
	// The looks counted the time without a helper, up to the last of them (none longer than 3 looks apart: the
	// waits of 2m40s and 5m count up to their looks too)
	d := dayOf(t, g, "2027-03-01", emp)
	if d.NotGathered == 0 || d.ActiveMs != 0 {
		t.Fatalf("%+v", d)
	}
}

// The time not gathered: a helper ended, or quiet while it runs; the looks count it, never across a sleep, and a
// sample after a quiet stretch counts no time before it
func TestSessionsNotGathered(t *testing.T) {
	g := NewGatherer(time.UTC)
	ss := NewSessions(g)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	list := []Session{{ID: 1, Logon: 10, Active: true, Employee: emp}}
	st := ss.Look(at, list)[0]
	send := func(i int) error { return ss.Line(st, line(t, notepad), at.Add(time.Duration(i)*Step), false) }
	for i := 0; i <= 6; i++ { // 30 s gathered
		if err := send(i); err != nil {
			t.Fatal(err)
		}
	}
	ss.Look(at.Add(LookEvery), list) // gathering
	// Quiet from 30 s: the looks at 60 s and 90 s wait (a sign-out's stretch isn't counted), the one at 120 s counts it
	ss.Look(at.Add(2*LookEvery), list)
	ss.Look(at.Add(3*LookEvery), list)
	if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 0 {
		t.Fatalf("quiet a minute: %+v", d)
	}
	ss.Look(at.Add(4*LookEvery), list)
	if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 90000 || d.ActiveMs != 30000 {
		t.Fatalf("quiet: %+v", d)
	}
	// Its next samples, 2 s and 7 s after the look: the first counts no time before it, gathered or not
	for _, after := range []time.Duration{2 * time.Second, 7 * time.Second} {
		if err := ss.Line(st, line(t, notepad), at.Add(4*LookEvery+after), false); err != nil {
			t.Fatal(err)
		}
	}
	if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 90000 || d.ActiveMs != 35000 {
		t.Fatalf("after the quiet: %+v", d)
	}
	// The computer slept 8 hours: the look after it counts nothing, nor does the sample
	wake := at.Add(8 * time.Hour)
	ss.Look(wake, list)
	if err := ss.Line(st, line(t, notepad), wake.Add(2*time.Second), false); err != nil {
		t.Fatal(err)
	}
	if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 90000 || d.ActiveMs != 35000 {
		t.Fatalf("after a sleep: %+v", d)
	}
	// A disconnected session counts nothing
	list[0].Active = false
	for i := 1; i <= 5; i++ {
		ss.Look(wake.Add(time.Duration(i)*LookEvery), list)
	}
	if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 90000 {
		t.Fatalf("disconnected: %+v", d)
	}
}

// A sample's gap of its own: a helper quiet between two looks counts as not gathered from its sample
func TestSessionsGapInSamples(t *testing.T) {
	g := NewGatherer(time.UTC)
	ss := NewSessions(g)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	list := []Session{{ID: 1, Logon: 10, Active: true, Employee: emp}}
	st := ss.Look(at, list)[0]
	for _, s := range []time.Duration{time.Second, 6 * time.Second, 26 * time.Second} {
		if err := ss.Line(st, line(t, notepad), at.Add(s), false); err != nil {
			t.Fatal(err)
		}
	}
	// 6 s → 26 s: 5 s counted active, 15 s not gathered
	if d := dayOf(t, g, "2027-03-01", emp); d.ActiveMs != 10000 || d.NotGathered != 15000 {
		t.Fatalf("%+v", d)
	}
}

// A helper's lines it may not give: a session gone or with another helper, a line not of the sample's shape, more
// than MaxLines in a minute
func TestSessionsRefused(t *testing.T) {
	g := NewGatherer(time.UTC)
	ss := NewSessions(g)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	list := []Session{{ID: 1, Logon: 10, Active: true, Employee: emp}}
	st := ss.Look(at, list)[0]
	if err := ss.Line(st, []byte(`{"idle":1,"program":"","name":"","kind":"","title":"","app":"","x":1}`), at, false); err == nil {
		t.Fatal("a line of another shape taken")
	}
	for i := 1; ; i++ {
		err := ss.Line(st, line(t, notepad), at.Add(time.Duration(i)*time.Second), false)
		if i < MaxLines && err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if i >= MaxLines {
			if err == nil || !strings.Contains(err.Error(), "lines in a minute") {
				t.Fatalf("line %d: %v", i, err)
			}
			break
		}
	}
	old := st
	ss.Ended(st, 1, at.Add(time.Minute))
	st = ss.Look(at.Add(2*time.Minute), list)[0]
	if err := ss.Line(old, line(t, notepad), at.Add(2*time.Minute), false); !errors.Is(err, ErrGone) {
		t.Fatalf("the old helper's line: %v", err)
	}
	if wait := ss.Ended(old, 1, at.Add(2*time.Minute)); wait != 0 {
		t.Fatalf("the old helper's end: %s", wait)
	}
	if len(ss.Running()) != 1 || ss.Running()[0].Gen != st.Gen {
		t.Fatalf("running %+v", ss.Running())
	}
	// The account no longer an employee's: forgotten, its helper's lines refused
	ss.Look(at.Add(3*time.Minute), []Session{{ID: 1, Logon: 10, Active: true}})
	if err := ss.Line(st, line(t, notepad), at.Add(3*time.Minute), false); !errors.Is(err, ErrGone) {
		t.Fatalf("after the mark went: %v", err)
	}
}

// The locked session's samples count no active time
func TestSessionsLocked(t *testing.T) {
	g := NewGatherer(time.UTC)
	ss := NewSessions(g)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	st := ss.Look(at, []Session{{ID: 1, Logon: 10, Active: true, Employee: emp}})[0]
	for i := 0; i <= 6; i++ {
		if err := ss.Line(st, line(t, notepad), at.Add(time.Duration(i)*Step), true); err != nil {
			t.Fatal(err)
		}
	}
	if d := dayOf(t, g, "2027-03-01", emp); d.ActiveMs != 0 || d.NotGathered != 0 {
		t.Fatalf("%+v", d)
	}
}

// The helper's line: within its limits whatever it read, and ParseSample's shape
func TestSampleLine(t *testing.T) {
	long := strings.Repeat("ż", 2000)
	for _, s := range []Sample{
		{Idle: 5, Program: `C:\Program Files\Microsoft\Edge\Application\msedge.exe`, Name: "Microsoft Edge", Title: "a\tb" + long},
		{Idle: 5, Program: `C:\x\` + long, Name: long},
		{Idle: 5, Program: `C:\` + strings.Repeat("😀", 1100)},
		{Idle: 5, Program: `C:\Windows\notepad.exe`, Title: "not a browser's", App: "x"},
		{Idle: 5, Kind: KindElevated, Program: `C:\x.exe`},
		{Idle: 5},
		{Idle: 5, Program: `C:\Program Files\Google\Chrome\Application\chrome.exe`, Title: strings.Repeat("&", 200), App: "x"},
		{Idle: 5, Program: `C:\` + strings.Repeat(`\`, 1020) + "x.exe", Name: strings.Repeat("😀", 200)},
		{Idle: 5, Program: "C:\\a\xffb.exe"},
	} {
		b := s.Line()
		if len(b) > MaxLine {
			t.Fatalf("a line of %d bytes", len(b))
		}
		if _, err := ParseSample(b); err != nil {
			t.Fatalf("%s: %v", b[:min(len(b), 120)], err)
		}
	}
}

// Edge's profiles' names from its Local State
func TestEdgeProfiles(t *testing.T) {
	ls := `{"browser":{"x":1},"profile":{"info_cache":{"Default":{"name":"Profil 1","user_name":"jan@example.net"},` +
		`"Profile 1":{"name":"Praca"},"Profile 2":{"name":"Praca"},"Profile 3":{"name":"a\u0007b"},"Profile 4":{"name":"  "}}}}`
	if got := fmt.Sprint(EdgeProfiles([]byte(ls))); got != "[Praca Profil 1]" {
		t.Fatalf("%s", got)
	}
	for _, bad := range []string{"", "{", `{"profile":[]}`, `[]`} {
		if got := EdgeProfiles([]byte(bad)); got != nil {
			t.Fatalf("%q: %v", bad, got)
		}
	}
}

// The dates changed since the last call, to be kept; those taken back aren't
func TestDirty(t *testing.T) {
	g := NewGatherer(time.UTC)
	g.Restore([]Day{{Date: "2027-02-27", Employee: emp, ActiveMs: 5}})
	if d := g.Dirty(); len(d) != 0 {
		t.Fatalf("restored dates dirty: %v", d)
	}
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	g.Take(1, emp, false, at, notepad)
	if d := g.Dirty(); len(d) != 0 {
		t.Fatalf("a first sample counted: %v", d)
	}
	g.Take(1, emp, false, at.Add(Step), notepad)
	g.NotGathered(emp, time.Date(2027, 2, 28, 9, 0, 0, 0, time.UTC), time.Minute)
	if d := fmt.Sprint(g.Dirty()); d != "[2027-02-28 2027-03-01]" {
		t.Fatalf("%s", d)
	}
	if d := g.Dirty(); len(d) != 0 {
		t.Fatalf("again: %v", d)
	}
	g.MarkDirty("2027-02-28") // its keeping failed
	if d := fmt.Sprint(g.Dirty()); d != "[2027-02-28]" {
		t.Fatalf("marked again: %s", d)
	}
}

// The samples stop a while before a sign-out ends the helper: that stretch isn't counted; a helper that ends otherwise
// counts its quiet stretch at its end
func TestSessionsSignOutStretch(t *testing.T) {
	for _, c := range []struct {
		code uint32
		want int64
	}{{ExitSignedOut, 0}, {ExitClosing, 0}, {1, 25000}} {
		g := NewGatherer(time.UTC)
		ss := NewSessions(g)
		at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
		list := []Session{{ID: 1, Logon: 10, Active: true, Employee: emp}}
		st := ss.Look(at, list)[0]
		for i := 0; i <= 2; i++ {
			if err := ss.Line(st, line(t, notepad), at.Add(time.Duration(i)*Step), false); err != nil {
				t.Fatal(err)
			}
		}
		ss.Look(at.Add(LookEvery), list) // quiet 20 s: waits
		ss.Ended(st, c.code, at.Add(35*time.Second))
		if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != c.want || d.ActiveMs != 10000 {
			t.Fatalf("%#x: %+v", c.code, d)
		}
	}
}

// A session still signed in long after its helper ended with the sign-out's code isn't being closed: an employee
// ended the helper so, or a start failed in a session that goes on. Its helper starts again, and the time since its
// end counts as not gathered.
func TestSessionsNotClosingAfterAll(t *testing.T) {
	for _, code := range []uint32{ExitSignedOut, ExitClosing} {
		g := NewGatherer(time.UTC)
		ss := NewSessions(g)
		at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
		list := []Session{{ID: 1, Logon: 10, Active: true, Employee: emp}}
		st := ss.Look(at, list)[0]
		ss.Ended(st, code, at.Add(time.Second))
		var again []Start
		for i := 1; i <= 7 && len(again) == 0; i++ {
			now := at.Add(time.Duration(i) * LookEvery)
			if again = ss.Look(now, list); len(again) != 0 && now.Sub(at.Add(time.Second)) <= CloseGrace {
				t.Fatalf("%#x: started again %s after its end", code, now.Sub(at))
			}
		}
		if len(again) != 1 {
			t.Fatalf("%#x: not started again in a session that goes on", code)
		}
		if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 209000 {
			t.Fatalf("%#x: %+v", code, d)
		}
	}
}

// A helper that gives no samples for QuietLong in a connected, unlocked session is to be ended (then started again);
// in a locked or disconnected one it is left (a computer in Modern Standby suspends it)
func TestSessionsStalled(t *testing.T) {
	g := NewGatherer(time.UTC)
	ss := NewSessions(g)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	list := []Session{{ID: 1, Logon: 10, Active: true, Employee: emp}}
	st := ss.Look(at, list)[0]
	if err := ss.Line(st, line(t, notepad), at.Add(time.Second), false); err != nil {
		t.Fatal(err)
	}
	if s := ss.Stalled(at.Add(time.Second + QuietLong)); len(s) != 0 {
		t.Fatalf("stalled at QuietLong: %+v", s)
	}
	if s := ss.Stalled(at.Add(2*time.Second + QuietLong)); len(s) != 1 || s[0].Gen != st.Gen {
		t.Fatalf("not stalled: %+v", s)
	}
	list[0].Locked = true
	ss.Look(at.Add(2*QuietLong), list)
	if s := ss.Stalled(at.Add(2 * QuietLong)); len(s) != 0 {
		t.Fatalf("stalled while locked: %+v", s)
	}
}

// A locked session's time, or one whose lock isn't known, doesn't count as not gathered: none of it could count
// active
func TestSessionsLockedNotGathered(t *testing.T) {
	g := NewGatherer(time.UTC)
	ss := NewSessions(g)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	list := []Session{{ID: 1, Logon: 10, Active: true, Locked: true, Employee: emp}}
	st := ss.Look(at, list)[0]
	ss.Ended(st, 1, at)
	for i := 1; i <= 10; i++ {
		ss.Look(at.Add(time.Duration(i)*LookEvery), list) // its helper started again and ended at once, each time
		for _, s := range ss.Running() {
			ss.Ended(s, 1, at.Add(time.Duration(i)*LookEvery))
		}
	}
	if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 0 {
		t.Fatalf("locked: %+v", d)
	}
	list[0].Locked = false
	ss.Look(at.Add(11*LookEvery), list)
	ss.Look(at.Add(12*LookEvery), list)
	if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 30000 {
		t.Fatalf("unlocked: %+v", d)
	}
}

// A lock or a disconnection a look sees doesn't hide the time not gathered before it: an employee who ended the
// helper with the sign-out's code, then locked and unlocked the session, still has that time counted
func TestSessionsLockKeepsPending(t *testing.T) {
	g := NewGatherer(time.UTC)
	ss := NewSessions(g)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	list := []Session{{ID: 1, Logon: 10, Active: true, Employee: emp}}
	st := ss.Look(at, list)[0]
	ss.Ended(st, ExitSignedOut, at)
	for i := 1; i <= 5; i++ { // 150 s unlocked, being closed
		ss.Look(at.Add(time.Duration(i)*LookEvery), list)
	}
	list[0].Locked = true
	ss.Look(at.Add(170*time.Second), list) // locked: the 170 s before held
	list[0].Locked = false
	again := ss.Look(at.Add(200*time.Second), list) // unlocked, past CloseGrace: started again
	if len(again) != 1 {
		t.Fatal("not started again")
	}
	if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 170000 {
		t.Fatalf("%+v", d)
	}
	// A real sign-out drops it: held, then the helper's end with the sign-out's code
	if err := ss.Line(again[0], line(t, notepad), at.Add(201*time.Second), false); err != nil {
		t.Fatal(err)
	}
	list[0].Locked = true
	ss.Look(at.Add(260*time.Second), list) // quiet 59 s, then locked: held
	ss.Ended(again[0], ExitSignedOut, at.Add(265*time.Second))
	ss.Look(at.Add(290*time.Second), nil) // the session gone
	if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 170000 {
		t.Fatalf("after a sign-out: %+v", d)
	}
}

// In a locked session neither a sample after a quiet stretch nor a helper's end counts it as not gathered
func TestSessionsLockedStretches(t *testing.T) {
	g := NewGatherer(time.UTC)
	ss := NewSessions(g)
	at := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	list := []Session{{ID: 1, Logon: 10, Active: true, Locked: true, Employee: emp}}
	st := ss.Look(at, list)[0]
	if err := ss.Line(st, line(t, notepad), at.Add(time.Second), true); err != nil {
		t.Fatal(err)
	}
	ss.Look(at.Add(LookEvery), list)
	if err := ss.Line(st, line(t, notepad), at.Add(LookEvery+50*time.Second), true); err != nil { // after a wake
		t.Fatal(err)
	}
	ss.Ended(st, 1, at.Add(LookEvery+78*time.Second))
	if d := dayOf(t, g, "2027-03-01", emp); d.NotGathered != 0 {
		t.Fatalf("%+v", d)
	}
}
