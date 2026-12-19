package inventory

import (
	"slices"
	"testing"
	"time"
)

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.10", "1.9", 1}, {"24.08", "24.8", 0}, {"1.2", "1.2.1", -1}, {"131.0.6778.86", "131.0.6778.109", -1},
		{"2.0b", "2.0a", 1}, {"99999999999999999999999999999.1", "99999999999999999999999999999.2", -1}, {"", "1", -1}} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%q vs %q: %d", c.a, c.b, got)
		}
	}
}

func TestFilter(t *testing.T) {
	row := func() Row {
		return Row{ReportedAt: time.Now(), Admins: []string{`OFFICE-03\Administrator`, `AzureAD\JanKowalski`},
			BitLocker: map[string]any{"C:": map[string]any{"protection": "on"}, "D:": map[string]any{"protection": "off"}},
			Programs:  []Program{{"Mozilla Firefox", "128.5.1"}, {"Mozilla Maintenance Service", ""}}}
	}
	none := Row{}
	if !(Filter{}).choose(&none) || (Filter{BitLockerOff: true}).choose(&none) {
		t.Fatal("a computer without a report: shown only without a filter")
	}
	r := row()
	if !(Filter{Program: "mozilla", Older: "133"}).choose(&r) || len(r.Programs) != 1 || r.Programs[0].Name != "Mozilla Firefox" {
		t.Fatalf("older than 133: %v", r.Programs)
	}
	r = row()
	if (Filter{Program: "mozilla", Older: "128.5.1"}).choose(&r) {
		t.Fatal("not older than itself")
	}
	r = row()
	r.Programs = []Program{{"Tool", "v1.2"}}
	if !(Filter{Program: "tool", Older: "Version 1.3"}).choose(&r) {
		t.Fatal("v1.2 is older than 1.3")
	}
	r = row()
	if !(Filter{Program: "mozilla", Older: "abc"}).choose(&r) || len(r.Programs) != 2 {
		t.Fatal("an Older without a digit: no version given")
	}
	r = row()
	if !(Filter{BitLockerOff: true}).choose(&r) {
		t.Fatal("a drive off")
	}
	r = row()
	r.BitLocker = map[string]any{"C:": map[string]any{"protection": "on"}}
	if (Filter{BitLockerOff: true}).choose(&r) {
		t.Fatal("all on")
	}
	f := Filter{Admins: []string{"administrator", `azuread\jankowalski`}}
	if r := row(); f.choose(&r) {
		t.Fatalf("all allowed: %v", f.Strangers(r.Admins))
	}
	f = Filter{Admins: []string{"Administrator"}}
	if r := row(); !f.choose(&r) || !slices.Equal(f.Strangers(r.Admins), []string{`AzureAD\JanKowalski`}) {
		t.Fatal("a stranger")
	}
	f = Filter{Admins: []string{`OTHER\Administrator`}}
	if r := row(); len(f.Strangers(r.Admins)) != 2 {
		t.Fatal("a name with \\ is that account only")
	}
}

// The Windows updates waiting, as the computer reports them: those wmanager installs first, a value of another kind
// left out; the filter chooses the computers with some to install.
func TestUpdatesOf(t *testing.T) {
	now := map[string]any{"updates": map[string]any{"last_search": "2026-12-02T08:00:00Z", "waiting": map[string]any{
		"a1": map[string]any{"kb": "KB5000001", "title": "Driver", "kind": "driver", "size_mb": 3.5, "optional": false, "wanted": false},
		"b2": map[string]any{"kb": "KB5000002", "title": "Cumulative", "kind": "security", "size_mb": "big", "wanted": true},
		"c3": map[string]any{"title": 7}, "d4": "text",
	}}}
	us, last, known := UpdatesOf(now)
	if !known || last != "2026-12-02T08:00:00Z" || len(us) != 2 || us[0].Title != "Cumulative" || us[0].SizeMB != nil || *us[1].SizeMB != 3.5 ||
		Wanted(us) != 1 {
		t.Fatalf("%+v %q", us, last)
	}
	// A BIOS's firmware from Windows Update (v1.4, part 33a): its own kind; a kind the server doesn't know: other
	firmware := map[string]any{"updates": map[string]any{"waiting": map[string]any{
		"e5": map[string]any{"title": "Lenovo - Firmware - 1.21", "kind": "firmware"},
		"f6": map[string]any{"title": "x", "kind": "bios"},
	}}}
	if us, _, _ := UpdatesOf(firmware); len(us) != 2 || us[0].Kind != "firmware" || us[1].Kind != "other" {
		t.Fatalf("firmware: %+v", us)
	}
	if us, last, known := UpdatesOf(map[string]any{"updates": "x"}); us != nil || last != "" || known {
		t.Fatal("of another kind")
	}
	if _, _, known := UpdatesOf(map[string]any{"updates": map[string]any{"failed_30d": 0.0}}); known {
		t.Fatal("none told: unknown, not none")
	}
	r := Row{ReportedAt: time.Now(), Updates: us}
	if !(Filter{Updates: true}).choose(&r) {
		t.Fatal("one to install")
	}
	r.Updates = us[1:]
	if (Filter{Updates: true}).choose(&r) {
		t.Fatal("none to install")
	}
}
