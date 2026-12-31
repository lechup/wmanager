package activity

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// A day to the server (part 44c-2) is the day's sums whole, every member as the computer keeps it, its marks left
// out; a text the call wouldn't take fitted, not the day refused.
func TestDayWire(t *testing.T) {
	d := Day{Date: "2027-01-04", Employee: emp, ActiveMs: 9, NotGathered: 4, OtherPrograms: 5, OtherTitles: 6, OtherStarted: 7,
		Programs: []ProgramTime{{Program: `C:\a.exe`, Name: "A", Kind: "store", App: "A.App", Ms: 3}},
		Titles:   []TitleTime{{Browser: "chrome", Title: "Mail", Ms: 2}},
		Started:  []StartedProgram{{Program: `C:\b.exe`, Windows: true, Count: 2}},
		Prints:   []PrintCount{{Printer: "HP", Jobs: 1, Pages: 4}}, OtherPrints: PrintCount{Jobs: 2, Pages: 3},
		Network: []NetworkUse{{Program: `c:\c.exe`, SentBytes: 10, RecvBytes: 20}}, OtherNetwork: NetworkUse{SentBytes: 1, RecvBytes: 2},
		Marks: map[string]int64{"Security": 7}}
	d.HoursMs[9] = 9
	all := func(v any) map[string]any {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		json.Unmarshal(b, &m)
		return m
	}
	want := all(d)
	delete(want, "marks")
	if got := all(d.Wire()); !reflect.DeepEqual(got, want) {
		t.Fatalf("a person's day:\n got %v\nwant %v", got, want)
	}
	pc := Day{Date: "2027-01-04", Power: &Power{Sleeps: 1, Hibernations: 2, SleptMs: 3, OnMainsMs: 4, OnBatteryMs: 5,
		Batteries: []Battery{{Name: "BAT0", DesignMWh: 50000, FullMWh: 41000, Cycles: 300}}}}
	want = all(pc)
	delete(want, "marks")
	if got := all(pc.Wire()); !reflect.DeepEqual(got, want) {
		t.Fatalf("the computer's own:\n got %v\nwant %v", got, want)
	}
	// Fitted
	d.Titles[0].Title = "Mail\x01" + strings.Repeat("x", 300)
	if w := d.Wire(); len(w.Titles) != 1 || w.Titles[0].Title != "Mail"+strings.Repeat("x", 196) {
		t.Fatalf("not fitted: %q", w.Titles[0].Title)
	}
}
