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
