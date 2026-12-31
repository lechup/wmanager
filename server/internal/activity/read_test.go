package activity

import (
	"fmt"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// A period's sums: each program, page title, program started, printer and network's program summed across the days
// and computers, the most first; past TotalRows the rest summed in the others with those the computers summed so.
func TestTotal(t *testing.T) {
	a, as := Day{ActiveMs: 10, NotGatheredMs: 1}, Sums{
		Programs: []agentproto.ActivityProgram{{Program: `C:\a.exe`, Name: "A", Ms: 4}, {Kind: "store", App: "X.App", Ms: 6}},
		Titles:   []agentproto.ActivityTitle{{Browser: "msedge", Title: "Mail", Ms: 3}}, OtherTitles: 2,
		Started: []agentproto.ActivityStarted{{Program: `C:\a.exe`, Count: 2}},
		Prints:  []agentproto.ActivityPrints{{Printer: "HP", Jobs: 1, Pages: 2}}, OtherPrints: agentproto.ActivityPrints{Jobs: 1, Pages: 1},
		Network: []agentproto.ActivityNetwork{{Program: `c:\a.exe`, SentBytes: 5, RecvBytes: 5}}}
	a.HoursMs[9] = 10
	b, bs := Day{ActiveMs: 20}, Sums{
		Programs: []agentproto.ActivityProgram{{Program: `C:\a.exe`, Ms: 16}}, OtherPrograms: 1,
		Titles:  []agentproto.ActivityTitle{{Browser: "chrome", Title: "Mail", Ms: 1}},
		Started: []agentproto.ActivityStarted{{Program: `C:\a.exe`, Count: 3}, {Program: `C:\a.exe`, Windows: true, Count: 1}},
		Prints:  []agentproto.ActivityPrints{{Printer: "HP", Jobs: 2, Pages: 5}},
		Network: []agentproto.ActivityNetwork{{Program: `C:\A.exe`, SentBytes: 1}}}
	b.HoursMs[9] = 20
	sm := NewSummer()
	sm.Add(a, as)
	sm.Add(b, bs)
	got := sm.Totals()
	want := fmt.Sprint(Totals{ActiveMs: 30, NotGatheredMs: 1, HoursMs: [24]int64{9: 30},
		Programs:        []agentproto.ActivityProgram{{Program: `C:\a.exe`, Name: "A", Ms: 20}, {Kind: "store", App: "X.App", Ms: 6}},
		OtherProgramsMs: 1,
		Titles:          []agentproto.ActivityTitle{{Browser: "msedge", Title: "Mail", Ms: 3}, {Browser: "chrome", Title: "Mail", Ms: 1}},
		OtherTitlesMs:   2,
		Started:         []agentproto.ActivityStarted{{Program: `C:\a.exe`, Count: 5}, {Program: `C:\a.exe`, Windows: true, Count: 1}},
		Prints:          []agentproto.ActivityPrints{{Printer: "HP", Jobs: 3, Pages: 7}}, OtherPrints: agentproto.ActivityPrints{Jobs: 1, Pages: 1},
		Network: []agentproto.ActivityNetwork{{Program: `C:\A.exe`, SentBytes: 6, RecvBytes: 5}}})
	if fmt.Sprint(got) != want {
		t.Fatalf("\n got %v\nwant %s", got, want)
	}
	// Past TotalRows: the rest in the others
	var many Sums
	for i := range TotalRows + 5 {
		many.Programs = append(many.Programs, agentproto.ActivityProgram{Program: fmt.Sprintf(`C:\%03d.exe`, i), Ms: int64(1000 - i)})
		many.Network = append(many.Network, agentproto.ActivityNetwork{Program: fmt.Sprintf(`c:\%03d.exe`, i), RecvBytes: 1})
	}
	many.OtherPrograms = 7
	sm = NewSummer()
	sm.Add(Day{}, many)
	got = sm.Totals()
	var rest int64
	for i := TotalRows; i < TotalRows+5; i++ {
		rest += int64(1000 - i)
	}
	if len(got.Programs) != TotalRows || got.Programs[0].Program != `C:\000.exe` || got.OtherProgramsMs != 7+rest ||
		len(got.Network) != TotalRows || got.OtherNetwork.RecvBytes != 5 {
		t.Fatalf("past the rows: %d %d %d %d", len(got.Programs), got.OtherProgramsMs, len(got.Network), got.OtherNetwork.RecvBytes)
	}
	// Past SumKeys names: a new one summed in the others at once, one known still apart
	sm = NewSummer()
	for i := range SumKeys + 3 {
		sm.Add(Day{}, Sums{Titles: []agentproto.ActivityTitle{{Browser: "msedge", Title: fmt.Sprint(i), Ms: 1}},
			Prints: []agentproto.ActivityPrints{{Printer: fmt.Sprint(i), Jobs: 1, Pages: 2}}})
	}
	sm.Add(Day{}, Sums{Titles: []agentproto.ActivityTitle{{Browser: "msedge", Title: "0", Ms: 10}}})
	if got = sm.Totals(); len(sm.titles) != SumKeys || got.Titles[0].Title != "0" || got.Titles[0].Ms != 11 ||
		got.OtherTitlesMs != SumKeys+3-TotalRows || got.OtherPrints.Jobs != SumKeys+3-TotalRows || got.OtherPrints.Pages != 2*(SumKeys+3-TotalRows) {
		t.Fatalf("past the keys: %d %v %d %+v", len(sm.titles), got.Titles[0], got.OtherTitlesMs, got.OtherPrints)
	}
}

// A period's bounds: dates, From not after To, at most MaxPeriod days, To not after tomorrow.
func TestCheckPeriod(t *testing.T) {
	now := time.Date(2027, 3, 2, 12, 0, 0, 0, time.UTC)
	for p, ok := range map[Period]bool{
		{From: "2027-03-02", To: "2027-03-02"}: true,
		{From: "2026-12-03", To: "2027-03-02"}: true,
		{From: "2026-12-02", To: "2027-03-02"}: false,
		{From: "2026-12-02", To: "2026-12-03"}: true,
		{From: "2026-12-01", To: "2026-12-02"}: false,
		{From: "0000-01-01", To: "0000-01-02"}: false,
		{From: "2027-03-02", To: "2027-03-03"}: true,
		{From: "2027-03-02", To: "2027-03-04"}: false,
		{From: "2027-03-02", To: "2027-03-01"}: false,
		{From: "2027-3-2", To: "2027-03-02"}:   false,
		{From: "", To: "2027-03-02"}:           false,
	} {
		if CheckPeriod(p, now) != ok {
			t.Errorf("%v: %v", p, !ok)
		}
	}
}

// A battery's wear: the share of its design's capacity it no longer holds; none when unknown or not below it.
func TestBatteries(t *testing.T) {
	got := Batteries([]agentproto.ActivityBattery{{Name: "A", DesignMWh: 50000, FullMWh: 40000}, {Name: "B", DesignMWh: 0, FullMWh: 40000},
		{Name: "C", DesignMWh: 40000, FullMWh: 45000}, {Name: "D", DesignMWh: 40000}})
	if len(got) != 4 || got[0].WornPercent != 20 || got[1].WornPercent != 0 || got[2].WornPercent != 0 || got[3].WornPercent != 0 || got[0].Name != "A" {
		t.Fatalf("%+v", got)
	}
}
