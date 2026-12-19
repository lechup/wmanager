package agentproto

import (
	"strings"
	"testing"
)

func TestFirmwareValid(t *testing.T) {
	good := func() Firmware {
		return Firmware{Checked: "2026-12-19T10:00:00Z", Maker: "dell", BIOS: "1.38.0", Newer: true,
			Latest: &FirmwareUpdate{Name: "Latitude 5490 System BIOS", Version: "1.41.0", Released: "2025-06-12",
				Importance: "critical", Size: 13662488}}
	}
	if !good().Valid() {
		t.Fatal("a good one refused")
	}
	if f := (Firmware{Checked: "2026-12-19T10:00:00+01:00", Maker: "hp"}); !f.Valid() {
		t.Error("none listed refused")
	}
	for name, change := range map[string]func(*Firmware){
		"no time":           func(f *Firmware) { f.Checked = "" },
		"another maker":     func(f *Firmware) { f.Maker = "acer" },
		"a long BIOS":       func(f *Firmware) { f.BIOS = strings.Repeat("x", MaxFirmwareText+1) },
		"not UTF-8":         func(f *Firmware) { f.Latest.Name = "\xff" },
		"no version":        func(f *Firmware) { f.Latest.Version = "" },
		"a date of another": func(f *Firmware) { f.Latest.Released = "June 12, 2025" },
		"an importance":     func(f *Firmware) { f.Latest.Importance = "urgent" },
		"a size below 0":    func(f *Firmware) { f.Latest.Size = -1 },
		"newer than none":   func(f *Firmware) { f.Latest = nil },
	} {
		f := good()
		change(&f)
		if f.Valid() {
			t.Errorf("%s: taken", name)
		}
	}
}
