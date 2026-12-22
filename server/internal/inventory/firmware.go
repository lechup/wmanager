package inventory

import (
	"encoding/json/v2"
	"strings"

	"github.com/lechup/wmanager/internal/agentproto"
)

// FirmwareOf is the BIOS its maker's catalog lists for a computer, as its agent last read it (v1.4, part 33a: the
// report's now.firmware): nil when the report has none (an agent before v1.4, a computer not a Dell, a Lenovo or an
// HP, one not read yet) or one not as an agent gives it. The values are the computer's own words.
func FirmwareOf(now map[string]any) *agentproto.Firmware {
	v, ok := now["firmware"].(map[string]any)
	if !ok {
		return nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var f agentproto.Firmware
	if json.Unmarshal(raw, &f) != nil || !f.Valid() {
		return nil
	}
	return &f
}

// FirmwareUpdates is how many of the Windows updates waiting are firmware (a BIOS's, a dock's, a disk's), which the
// scheduled update never installs: the signed job bios-update installs a device's only with a newer BIOS from the
// maker, Windows Update's BIOS never.
func FirmwareUpdates(us []WaitingUpdate) int {
	n := 0
	for _, u := range us {
		if u.Kind == "firmware" {
			n++
		}
	}
	return n
}

// FirmwareWaiting says whether a computer has firmware to update: a newer BIOS its maker's catalog lists, or
// firmware Windows Update offers.
func FirmwareWaiting(f *agentproto.Firmware, us []WaitingUpdate) bool {
	return f != nil && f.Newer || FirmwareUpdates(us) > 0
}

// ModelOf is a computer's maker and model, as its inventory's system says them ("" when it doesn't).
func ModelOf(system map[string]any) string {
	maker, _ := system["manufacturer"].(string)
	model, _ := system["model"].(string)
	return strings.TrimSpace(strings.TrimSpace(maker) + " " + strings.TrimSpace(model))
}
