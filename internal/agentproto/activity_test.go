package agentproto

import (
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"bytes"
	"encoding/json/jsontext"
	"io"
)

func activityDay() ActivityDay {
	return ActivityDay{Date: "2027-03-01", Employee: strings.Repeat("ab", 16), ActiveMs: 3_600_000,
		HoursMs:  [24]int64{9: 1_800_000, 10: 1_800_000},
		Programs: []ActivityProgram{{Program: `C:\a.exe`, Name: "A", Ms: 3_000_000}, {Kind: "none", Ms: 600_000}},
		Titles:   []ActivityTitle{{Browser: "msedge.exe", Title: "Mail", Ms: 60_000}},
		Started:  []ActivityStarted{{Program: `C:\a.exe`, Count: 2}},
		Prints:   []ActivityPrints{{Printer: "HP", Jobs: 1, Pages: 3}}, OtherPrints: ActivityPrints{Jobs: 1, Pages: 1},
		Network: []ActivityNetwork{{Program: `c:\a.exe`, SentBytes: 10, RecvBytes: 20}}}
}

func TestCheckActivityDay(t *testing.T) {
	now := time.Date(2027, 3, 2, 3, 0, 0, 0, time.UTC)
	if err := CheckActivityDay(activityDay(), now); err != nil {
		t.Fatal(err)
	}
	own := ActivityDay{Date: "2027-03-01", Power: &ActivityPower{Sleeps: 1, SleptMs: 1000, Batteries: []ActivityBattery{{Name: "B", DesignMWh: 50000}}}}
	if err := CheckActivityDay(own, now); err != nil {
		t.Fatal("the computer's own:", err)
	}
	if err := CheckActivityDay(ActivityDay{Date: "2026-12-01", Employee: strings.Repeat("ab", 16)}, now); !errors.Is(err, ErrActivityOld) {
		t.Fatal("too old:", err)
	}
	if err := CheckActivityDay(ActivityDay{Date: "2026-12-02", Employee: strings.Repeat("ab", 16)}, now); err != nil {
		t.Fatal("90 days old:", err)
	}
	long := func(n int) string { return strings.Repeat("ż", n) }
	for name, change := range map[string]func(d *ActivityDay){
		"a date":                 func(d *ActivityDay) { d.Date = "2027-3-1" },
		"no date":                func(d *ActivityDay) { d.Date = "2027-02-30" },
		"after tomorrow":         func(d *ActivityDay) { d.Date = "2027-03-04" },
		"an employee":            func(d *ActivityDay) { d.Employee = strings.Repeat("AB", 16) },
		"power in a person's":    func(d *ActivityDay) { d.Power = &ActivityPower{} },
		"a negative time":        func(d *ActivityDay) { d.ActiveMs = -1 },
		"over a day":             func(d *ActivityDay) { d.ActiveMs = 25*3_600_000 + 1 },
		"not gathered":           func(d *ActivityDay) { d.NotGathered = -1 },
		"other programs":         func(d *ActivityDay) { d.OtherPrograms = -1 },
		"other titles":           func(d *ActivityDay) { d.OtherTitles = -1 },
		"other started":          func(d *ActivityDay) { d.OtherStarted = -1 },
		"an hour":                func(d *ActivityDay) { d.HoursMs[3] = 2*3_600_000 + 1 },
		"a kind":                 func(d *ActivityDay) { d.Programs[0].Kind = "x" },
		"no program, no kind":    func(d *ActivityDay) { d.Programs[0].Program = "" },
		"a long path":            func(d *ActivityDay) { d.Programs[0].Program = long(MaxActivityPath + 1) },
		"a long name":            func(d *ActivityDay) { d.Programs[0].Name = long(MaxActivityText + 1) },
		"a long app":             func(d *ActivityDay) { d.Programs[0].App = long(MaxActivityText + 1) },
		"a control":              func(d *ActivityDay) { d.Programs[0].Name = "a\tb" },
		"not UTF-8":              func(d *ActivityDay) { d.Programs[0].Name = "a\xffb" },
		"a program's time":       func(d *ActivityDay) { d.Programs[0].Ms = -1 },
		"no browser":             func(d *ActivityDay) { d.Titles[0].Browser = "" },
		"a long browser":         func(d *ActivityDay) { d.Titles[0].Browser = long(MaxActivityBrowser + 1) },
		"a long title":           func(d *ActivityDay) { d.Titles[0].Title = long(MaxActivityText + 1) },
		"a title's time":         func(d *ActivityDay) { d.Titles[0].Ms = 25*3_600_000 + 1 },
		"a started without":      func(d *ActivityDay) { d.Started[0].Program = "" },
		"a started count":        func(d *ActivityDay) { d.Started[0].Count = -1 },
		"a long started":         func(d *ActivityDay) { d.Started[0].Program = long(MaxActivityPath + 1) },
		"a printer without name": func(d *ActivityDay) { d.Prints[0].Printer = "" },
		"a printer's pages":      func(d *ActivityDay) { d.Prints[0].Pages = -1 },
		"a printer's jobs":       func(d *ActivityDay) { d.Prints[0].Jobs = -1 },
		"a long printer":         func(d *ActivityDay) { d.Prints[0].Printer = long(MaxActivityText + 1) },
		"other prints named":     func(d *ActivityDay) { d.OtherPrints.Printer = "x" },
		"other prints' pages":    func(d *ActivityDay) { d.OtherPrints.Pages = -1 },
		"a network without":      func(d *ActivityDay) { d.Network[0].Program = "" },
		"a network's bytes":      func(d *ActivityDay) { d.Network[0].SentBytes = -1 },
		"a network's received":   func(d *ActivityDay) { d.Network[0].RecvBytes = -1 },
		"other network named":    func(d *ActivityDay) { d.OtherNetwork.Program = "x" },
		"other network's bytes":  func(d *ActivityDay) { d.OtherNetwork.RecvBytes = -1 },
		"too many programs":      func(d *ActivityDay) { d.Programs = make([]ActivityProgram, MaxActivityPrograms+1) },
		"too many titles":        func(d *ActivityDay) { d.Titles = make([]ActivityTitle, MaxActivityTitles+1) },
		"too many started":       func(d *ActivityDay) { d.Started = make([]ActivityStarted, MaxActivityPrograms+1) },
		"too many printers":      func(d *ActivityDay) { d.Prints = make([]ActivityPrints, MaxActivityPrinters+1) },
		"too many network":       func(d *ActivityDay) { d.Network = make([]ActivityNetwork, MaxActivityPrograms+1) },
	} {
		d := activityDay()
		change(&d)
		if err := CheckActivityDay(d, now); err == nil || errors.Is(err, ErrActivityOld) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(d *ActivityDay){
		"a person's sums":    func(d *ActivityDay) { d.ActiveMs = 1 },
		"an hour":            func(d *ActivityDay) { d.HoursMs[0] = 1 },
		"a program":          func(d *ActivityDay) { d.Programs = []ActivityProgram{{Program: "x"}} },
		"not gathered":       func(d *ActivityDay) { d.NotGathered = 1 },
		"other prints":       func(d *ActivityDay) { d.OtherPrints.Jobs = 1 },
		"other network":      func(d *ActivityDay) { d.OtherNetwork.SentBytes = 1 },
		"other started":      func(d *ActivityDay) { d.OtherStarted = 1 },
		"other programs":     func(d *ActivityDay) { d.OtherPrograms = 1 },
		"other titles":       func(d *ActivityDay) { d.OtherTitles = 1 },
		"no power":           func(d *ActivityDay) { d.Power = nil },
		"sleeps":             func(d *ActivityDay) { d.Power.Sleeps = -1 },
		"hibernations":       func(d *ActivityDay) { d.Power.Hibernations = -1 },
		"slept":              func(d *ActivityDay) { d.Power.SleptMs = 25*3_600_000 + 1 },
		"on mains":           func(d *ActivityDay) { d.Power.OnMainsMs = -1 },
		"on battery":         func(d *ActivityDay) { d.Power.OnBatteryMs = -1 },
		"a battery's name":   func(d *ActivityDay) { d.Power.Batteries[0].Name = long(MaxActivityText + 1) },
		"a battery's full":   func(d *ActivityDay) { d.Power.Batteries[0].FullMWh = -1 },
		"its cycles":         func(d *ActivityDay) { d.Power.Batteries[0].Cycles = -1 },
		"its design":         func(d *ActivityDay) { d.Power.Batteries[0].DesignMWh = -1 },
		"too many batteries": func(d *ActivityDay) { d.Power.Batteries = make([]ActivityBattery, MaxActivityBatteries+1) },
	} {
		d := own
		p := *own.Power
		p.Batteries = append([]ActivityBattery(nil), own.Power.Batteries...)
		d.Power = &p
		change(&d)
		if err := CheckActivityDay(d, now); err == nil {
			t.Errorf("the computer's own, %s", name)
		}
	}
}

// A day at all its limits, each text of 4-byte characters, fits the call's size and its JSON tokens.
func TestActivityLimits(t *testing.T) {
	text := func(n int) string { return strings.Repeat("😀", n) }
	d := ActivityDay{Date: "2027-03-01", Employee: strings.Repeat("ab", 16)}
	for range MaxActivityPrograms {
		d.Programs = append(d.Programs, ActivityProgram{Program: text(MaxActivityPath), Name: text(MaxActivityText), Kind: "elevated",
			App: text(MaxActivityText), Ms: 1 << 40})
		d.Started = append(d.Started, ActivityStarted{Program: text(MaxActivityPath), Windows: true, Count: 1 << 40})
		d.Network = append(d.Network, ActivityNetwork{Program: text(MaxActivityPath), SentBytes: 1 << 50, RecvBytes: 1 << 50})
	}
	for range MaxActivityTitles {
		d.Titles = append(d.Titles, ActivityTitle{Browser: text(MaxActivityBrowser), Title: text(MaxActivityText), Ms: 1 << 40})
	}
	for range MaxActivityPrinters {
		d.Prints = append(d.Prints, ActivityPrints{Printer: text(MaxActivityText), Jobs: 1 << 40, Pages: 1 << 40})
	}
	b, err := json.Marshal(ActivitySend{Rev: 1 << 62, Day: d})
	if err != nil {
		t.Fatal(err)
	}
	dec := jsontext.NewDecoder(bytes.NewReader(b))
	n := 0
	for {
		if _, err := dec.ReadToken(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if len(b) > MaxActivityBody || n > MaxActivityTokens {
		t.Fatalf("%d bytes of %d, %d tokens of %d", len(b), MaxActivityBody, n, MaxActivityTokens)
	}
	t.Logf("%d bytes of %d, %d tokens of %d", len(b), MaxActivityBody, n, MaxActivityTokens)
}

// An odd item fitted or left out, not the day refused.
func TestNormalActivityDay(t *testing.T) {
	now := time.Date(2027, 3, 2, 3, 0, 0, 0, time.UTC)
	d := activityDay()
	d.Programs = append(d.Programs, ActivityProgram{Program: "C:\\a\x7fb\u0085.exe", Name: strings.Repeat("n", 300), Ms: 1},
		ActivityProgram{Program: `C:\x.exe`, Kind: "odd", Ms: 1}, ActivityProgram{Program: `C:\y.exe`, Ms: -1},
		ActivityProgram{Program: "\x01", Ms: 1})
	d.Titles = append(d.Titles, ActivityTitle{Browser: "\x01", Title: "t", Ms: 1}, ActivityTitle{Browser: "b", Title: "a\nb", Ms: 1})
	d.Started = append(d.Started, ActivityStarted{Program: "C:\\s\x7f.exe", Count: 1}, ActivityStarted{Program: `C:\z.exe`, Count: -1})
	d.Prints = append(d.Prints, ActivityPrints{Printer: "\x01"}, ActivityPrints{Printer: "P", Pages: -1})
	d.OtherPrints = ActivityPrints{Printer: "x", Jobs: 2}
	d.Network = append(d.Network, ActivityNetwork{Program: strings.Repeat("p", MaxActivityPath+5), SentBytes: 1},
		ActivityNetwork{Program: "q", RecvBytes: -1})
	d.OtherNetwork = ActivityNetwork{Program: "x", SentBytes: 5}
	n := NormalActivityDay(d)
	if err := CheckActivityDay(n, now); err != nil {
		t.Fatal(err)
	}
	if len(n.Programs) != 3 || n.Programs[2].Program != `C:\ab.exe` || len([]rune(n.Programs[2].Name)) != MaxActivityText {
		t.Fatalf("programs: %+v", n.Programs)
	}
	if len(n.Titles) != 2 || n.Titles[1].Title != "ab" || len(n.Started) != 2 || n.Started[1].Program != `C:\s.exe` ||
		len(n.Prints) != 1 || n.OtherPrints != (ActivityPrints{Jobs: 2}) || len(n.Network) != 2 ||
		len([]rune(n.Network[1].Program)) != MaxActivityPath || n.OtherNetwork != (ActivityNetwork{SentBytes: 5}) {
		t.Fatalf("%+v", n)
	}
	if len(d.Programs) != 6 || d.Programs[2].Program != "C:\\a\x7fb\u0085.exe" {
		t.Fatal("the day given changed")
	}
	d.OtherPrints, d.OtherNetwork = ActivityPrints{Jobs: -1, Pages: 3}, ActivityNetwork{SentBytes: 4, RecvBytes: -1}
	if n := NormalActivityDay(d); n.OtherPrints != (ActivityPrints{}) || n.OtherNetwork != (ActivityNetwork{}) {
		t.Fatalf("the others out of their bounds: %+v %+v", n.OtherPrints, n.OtherNetwork)
	}
	// Past its most: cut
	d = activityDay()
	d.Programs = make([]ActivityProgram, MaxActivityPrograms+3)
	for i := range d.Programs {
		d.Programs[i] = ActivityProgram{Program: "p", Ms: 1}
	}
	d.Titles = make([]ActivityTitle, MaxActivityTitles+1)
	for i := range d.Titles {
		d.Titles[i] = ActivityTitle{Browser: "b"}
	}
	d.Started = make([]ActivityStarted, MaxActivityPrograms+1)
	for i := range d.Started {
		d.Started[i] = ActivityStarted{Program: "s"}
	}
	d.Prints = make([]ActivityPrints, MaxActivityPrinters+1)
	for i := range d.Prints {
		d.Prints[i] = ActivityPrints{Printer: "p"}
	}
	d.Network = make([]ActivityNetwork, MaxActivityPrograms+1)
	for i := range d.Network {
		d.Network[i] = ActivityNetwork{Program: "n"}
	}
	if n := NormalActivityDay(d); len(n.Programs) != MaxActivityPrograms || len(n.Titles) != MaxActivityTitles ||
		len(n.Started) != MaxActivityPrograms || len(n.Prints) != MaxActivityPrinters || len(n.Network) != MaxActivityPrograms {
		t.Fatal("not cut")
	}
	// The computer's own: an odd battery left out, a long name cut
	own := ActivityDay{Date: "2027-03-01", Power: &ActivityPower{Batteries: []ActivityBattery{{Name: "B", DesignMWh: 1 << 40},
		{Name: strings.Repeat("b", 300), FullMWh: -1}, {Name: strings.Repeat("c", 300), Cycles: 1 << 40}, {Name: "\x01ok", Cycles: 3}}}}
	for range 4 {
		own.Power.Batteries = append(own.Power.Batteries, ActivityBattery{Name: "more"})
	}
	n = NormalActivityDay(own)
	if err := CheckActivityDay(n, now); err != nil || len(n.Power.Batteries) != MaxActivityBatteries || n.Power.Batteries[0].Name != "ok" ||
		len(own.Power.Batteries) != 8 {
		t.Fatalf("%+v %v", n.Power, err)
	}
	// The day's own times brought within their bounds, the day kept
	hours := ActivityDay{Date: "2027-03-01", Employee: strings.Repeat("a", 32), ActiveMs: dayMs + 1, NotGathered: 2 * dayMs,
		OtherPrograms: -1, OtherTitles: dayMs + 5, OtherStarted: maxCount + 1}
	hours.HoursMs[3], hours.HoursMs[4] = hourMs+1, -7
	if n := NormalActivityDay(hours); CheckActivityDay(n, now) != nil || n.ActiveMs != dayMs || n.NotGathered != dayMs ||
		n.OtherPrograms != 0 || n.OtherTitles != dayMs || n.OtherStarted != maxCount || n.HoursMs[3] != hourMs || n.HoursMs[4] != 0 {
		t.Fatalf("a person's times: %+v", n)
	}
	own = ActivityDay{Date: "2027-03-01", Power: &ActivityPower{Sleeps: -1, Hibernations: maxCount + 1, SleptMs: dayMs + 1,
		OnMainsMs: 2 * dayMs, OnBatteryMs: -3}}
	if n := NormalActivityDay(own); CheckActivityDay(n, now) != nil || n.Power.Sleeps != 0 || n.Power.Hibernations != maxCount ||
		n.Power.SleptMs != dayMs || n.Power.OnMainsMs != dayMs || n.Power.OnBatteryMs != 0 || own.Power.Sleeps != -1 {
		t.Fatalf("the power's: %+v", n.Power)
	}
	if ActivityFit("a\xffb", 5) != "ab" || ActivityFit("żółw", 2) != "żó" {
		t.Fatal("fit")
	}
}
