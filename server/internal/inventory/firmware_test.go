package inventory

import (
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// The BIOS its maker's catalog lists, as the computer reports it (v1.4, part 33a): only one as an agent gives it.
func TestFirmwareOf(t *testing.T) {
	good := map[string]any{"checked": "2026-12-19T12:17:04Z", "maker": "hp", "bios": "R70 Ver. 01.30.00",
		"latest": map[string]any{"name": "HP BIOS and System Firmware (R70)", "version": "01.37.01", "released": "2026-12-11",
			"importance": "critical", "size": float64(21768288)}, "newer": true, "later": "a member of a newer agent"}
	f := FirmwareOf(map[string]any{"firmware": good})
	if f == nil || f.Maker != "hp" || !f.Newer || f.Latest == nil || f.Latest.Version != "01.37.01" || f.Latest.Size != 21768288 {
		t.Fatalf("a reading: %+v", f)
	}
	if f := FirmwareOf(map[string]any{"firmware": map[string]any{"checked": "2026-12-19T12:17:04Z", "maker": "dell",
		"bios": "1.20.0"}}); f == nil || f.Latest != nil || f.Newer {
		t.Fatalf("a model its catalog doesn't list: %+v", f)
	}
	for name, v := range map[string]any{
		"none":           nil,
		"not an object":  "x",
		"another maker":  map[string]any{"checked": "2026-12-19T12:17:04Z", "maker": "acer", "bios": "1"},
		"no time":        map[string]any{"maker": "dell", "bios": "1"},
		"newer, no BIOS": map[string]any{"checked": "2026-12-19T12:17:04Z", "maker": "dell", "bios": "1", "newer": true},
		"a size not whole": map[string]any{"checked": "2026-12-19T12:17:04Z", "maker": "dell", "bios": "1",
			"latest": map[string]any{"name": "BIOS", "version": "2", "size": 1.5}},
		"a bad importance": map[string]any{"checked": "2026-12-19T12:17:04Z", "maker": "dell", "bios": "1",
			"latest": map[string]any{"name": "BIOS", "version": "2", "importance": "urgent"}},
	} {
		if f := FirmwareOf(map[string]any{"firmware": v}); f != nil {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if FirmwareOf(nil) != nil {
		t.Error("no report's now")
	}
}

// The filter's firmware: a newer BIOS its catalog lists or firmware Windows Update offers; its model: maker and model.
func TestFirmwareFilter(t *testing.T) {
	newer := &agentproto.Firmware{Checked: "2026-12-19T12:17:04Z", Maker: "dell", BIOS: "1.20.0",
		Latest: &agentproto.FirmwareUpdate{Name: "BIOS", Version: "1.41.0"}, Newer: true}
	same := &agentproto.Firmware{Checked: "2026-12-19T12:17:04Z", Maker: "dell", BIOS: "1.41.0",
		Latest: &agentproto.FirmwareUpdate{Name: "BIOS", Version: "1.41.0"}}
	wu := []WaitingUpdate{{Title: "Lenovo - Firmware - 1.21", Kind: "firmware"}, {Title: "Realtek - Audio", Kind: "driver"}}
	driver := wu[1:]
	for _, c := range []struct {
		name string
		f    *agentproto.Firmware
		us   []WaitingUpdate
		want bool
	}{{"a newer BIOS", newer, nil, true}, {"as new", same, driver, false}, {"none read", nil, nil, false},
		{"Windows Update's firmware", nil, wu, true}, {"both", newer, wu, true}} {
		r := Row{ReportedAt: time.Now(), Firmware: c.f, Updates: c.us,
			System: map[string]any{"manufacturer": "Dell Inc. ", "model": "Latitude 5490"}}
		if got := (Filter{Firmware: true}).choose(&r); got != c.want || FirmwareWaiting(c.f, c.us) != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if n := FirmwareUpdates(wu); n != 1 {
		t.Errorf("firmware updates: %d", n)
	}
	r := Row{ReportedAt: time.Now(), System: map[string]any{"manufacturer": "Dell Inc. ", "model": " Latitude 5490"}}
	if m := ModelOf(r.System); m != "Dell Inc. Latitude 5490" {
		t.Errorf("the model: %q", m)
	}
	for model, want := range map[string]bool{"latitude 54": true, "dell inc. latitude": true, "5590": false} {
		if got := (Filter{Model: model}).choose(&r); got != want {
			t.Errorf("model %q: %v", model, got)
		}
	}
	if (Filter{Model: "x"}).Set() != true || (Filter{Firmware: true}).Set() != true {
		t.Error("the filter's new parts narrow it")
	}
	if none := (Row{}); (Filter{Model: "latitude"}).choose(&none) {
		t.Error("a computer without a report, with a filter")
	}
	if m := ModelOf(map[string]any{"model": 5}); m != "" {
		t.Errorf("a model not a text: %q", m)
	}
}
