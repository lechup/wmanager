package activity

import (
	"fmt"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// A day's sum kept added to a period's: each list merged by its key, the most first, SumRows at most; the counts
// never past MaxBytes.
func TestKeptAdd(t *testing.T) {
	var v, k Summed
	for i := range 15 {
		v.Programs = append(v.Programs, agentproto.ActivityProgram{Program: fmt.Sprintf("a%02d", i), Ms: int64(100 + i)})
		k.Programs = append(k.Programs, agentproto.ActivityProgram{Program: fmt.Sprintf("b%02d", i), Ms: int64(200 + i)})
	}
	k.Programs = append(k.Programs, agentproto.ActivityProgram{Program: "a00", Name: "A", Ms: 1000})
	v.Network = []agentproto.ActivityNetwork{{Program: `C:\X.exe`, SentBytes: MaxBytes - 1}}
	k.Network = []agentproto.ActivityNetwork{{Program: `c:\x.exe`, SentBytes: 5}}
	k.HoursMs[3], k.ActiveMs, k.PowerDays = 7, 9, 2
	v.add(k)
	if len(v.Programs) != 30 {
		t.Fatalf("merged whole: %d", len(v.Programs))
	}
	v.top()
	if len(v.Programs) != SumRows || v.Programs[0] != (agentproto.ActivityProgram{Program: "a00", Name: "A", Ms: 1100}) ||
		v.Programs[1].Program != "b14" || v.Programs[15].Program != "b00" || v.Programs[SumRows-1].Program != "a11" {
		t.Fatalf("the programs: %+v", v.Programs)
	}
	if len(v.Network) != 1 || v.Network[0].SentBytes != MaxBytes || v.Network[0].Program != `c:\x.exe` {
		t.Fatalf("the network: %+v", v.Network)
	}
	if v.HoursMs[3] != 7 || v.ActiveMs != 9 || v.PowerDays != 2 || v.OtherProgramsMs != 0 {
		t.Fatalf("the totals: %+v", v)
	}
	if plus(MaxBytes, MaxBytes) != MaxBytes || plus(3, 4) != 7 || plus(0, -1) != 0 {
		t.Fatal("plus")
	}
}

// A unit's or a site's period: back dates at most (SumsBack the most), today one of them, to tomorrow at most.
func TestCheckSums(t *testing.T) {
	now := time.Date(2027, 3, 10, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		from, to string
		back     int
		ok       bool
	}{
		{"2026-03-10", "2027-03-10", 366, true}, {"2026-03-09", "2027-03-10", 366, false}, {"2026-03-09", "2027-03-10", 1000, false},
		{"2027-03-01", "2027-03-11", 10, true}, {"2027-02-28", "2027-03-10", 10, false}, {"2027-03-10", "2027-03-12", 10, false},
		{"2027-03-10", "2027-03-09", 10, false}, {"2027-03-10", "x", 10, false}, {"2027-03-10", "2027-03-10", 0, false},
	} {
		if CheckSums(Period{From: c.from, To: c.to}, now, c.back) != c.ok {
			t.Errorf("%+v", c)
		}
	}
}

// The days' cut an hour after the date turned: a day taken a moment before the turn goes with the next day's.
func TestPruneCut(t *testing.T) {
	if c := pruneCut(time.Date(2027, 3, 10, 0, 30, 0, 0, time.UTC)); c != "2026-12-09" {
		t.Fatal("just after midnight:", c)
	}
	if c := pruneCut(time.Date(2027, 3, 10, 1, 30, 0, 0, time.UTC)); c != "2026-12-10" {
		t.Fatal("after the margin:", c)
	}
}
