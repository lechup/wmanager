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
	a := Day{ActiveMs: 10, NotGatheredMs: 1, Sums: Sums{
		Programs: []agentproto.ActivityProgram{{Program: `C:\a.exe`, Name: "A", Ms: 4}, {Kind: "store", App: "X.App", Ms: 6}},
		Titles:   []agentproto.ActivityTitle{{Browser: "msedge", Title: "Mail", Ms: 3}}, OtherTitles: 2,
		Started: []agentproto.ActivityStarted{{Program: `C:\a.exe`, Count: 2}},
		Prints:  []agentproto.ActivityPrints{{Printer: "HP", Jobs: 1, Pages: 2}}, OtherPrints: agentproto.ActivityPrints{Jobs: 1, Pages: 1},
		Network: []agentproto.ActivityNetwork{{Program: `c:\a.exe`, SentBytes: 5, RecvBytes: 5}}}}
	a.HoursMs[9] = 10
	b := Day{ActiveMs: 20, Sums: Sums{
		Programs: []agentproto.ActivityProgram{{Program: `C:\a.exe`, Ms: 16}}, OtherPrograms: 1,
		Titles:  []agentproto.ActivityTitle{{Browser: "chrome", Title: "Mail", Ms: 1}},
		Started: []agentproto.ActivityStarted{{Program: `C:\a.exe`, Count: 3}, {Program: `C:\a.exe`, Windows: true, Count: 1}},
		Prints:  []agentproto.ActivityPrints{{Printer: "HP", Jobs: 2, Pages: 5}},
		Network: []agentproto.ActivityNetwork{{Program: `C:\A.exe`, SentBytes: 1}}}}
	b.HoursMs[9] = 20
	got := Total([]Day{a, b})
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
	var many Day
	for i := range TotalRows + 5 {
		many.Sums.Programs = append(many.Sums.Programs, agentproto.ActivityProgram{Program: fmt.Sprintf(`C:\%03d.exe`, i), Ms: int64(1000 - i)})
		many.Sums.Network = append(many.Sums.Network, agentproto.ActivityNetwork{Program: fmt.Sprintf(`c:\%03d.exe`, i), RecvBytes: 1})
	}
	many.Sums.OtherPrograms = 7
	got = Total([]Day{many})
	var rest int64
	for i := TotalRows; i < TotalRows+5; i++ {
		rest += int64(1000 - i)
	}
	if len(got.Programs) != TotalRows || got.Programs[0].Program != `C:\000.exe` || got.OtherProgramsMs != 7+rest ||
		len(got.Network) != TotalRows || got.OtherNetwork.RecvBytes != 5 {
		t.Fatalf("past the rows: %d %d %d %d", len(got.Programs), got.OtherProgramsMs, len(got.Network), got.OtherNetwork.RecvBytes)
	}
}

// A period's bounds: dates, From not after To, at most MaxPeriod days, To not after tomorrow.
func TestCheckPeriod(t *testing.T) {
	now := time.Date(2027, 3, 2, 12, 0, 0, 0, time.UTC)
	for p, ok := range map[Period]bool{
		{From: "2027-03-02", To: "2027-03-02"}: true,
		{From: "2026-12-03", To: "2027-03-02"}: true,
		{From: "2026-12-02", To: "2027-03-02"}: false,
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
