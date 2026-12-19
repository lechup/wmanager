package agentproto

import (
	"time"
	"unicode/utf8"
)

// The BIOS update the computer's maker's catalog lists for it (v1.4, part 33a; docs/v1.4.md "Drivers and BIOS"): the
// agent reads the catalog once a day and puts what it found into the inventory's now.firmware as it gives a report,
// and the last reading's error, when it failed, into errors.firmware (now.firmware then the one before, with its
// time). A computer whose maker's catalog isn't read (not a Dell, a Lenovo or an HP) has neither.

// Firmware is what the computer's maker's catalog lists for it, as now.firmware has it.
type Firmware struct {
	Checked string `json:"checked"` // when the catalog was read, RFC 3339
	Maker   string `json:"maker"`   // whose catalog: "dell", "lenovo", "hp"
	BIOS    string `json:"bios"`    // the computer's BIOS as it was compared (Win32_BIOS's SMBIOSBIOSVersion)
	// Latest is the newest BIOS the catalog lists for the computer; nil: none (a model it doesn't list, or one its
	// catalog can't be looked for by: an HP whose Windows doesn't tell its version, a Lenovo's model not a machine type)
	Latest *FirmwareUpdate `json:"latest,omitzero"`
	// Newer: Latest is newer than the computer's own BIOS, an update
	Newer bool `json:"newer,omitzero"`
}

// FirmwareUpdate is a BIOS a catalog lists, as the panel shows it: the job bios-update reads the catalog itself.
type FirmwareUpdate struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Released   string `json:"released,omitzero"`   // YYYY-MM-DD
	Importance string `json:"importance,omitzero"` // "critical", "recommended", "optional"
	Size       int64  `json:"size,omitzero"`       // bytes
}

// MaxFirmwareText is the longest name or version a Firmware gives, in bytes.
const MaxFirmwareText = 255

// Valid says whether a Firmware is one the agent gives: its time RFC 3339, a known maker, its texts of at most
// MaxFirmwareText bytes of UTF-8, an update's version given, its date YYYY-MM-DD, its importance known, its size not
// negative, and Newer only with an update.
func (f Firmware) Valid() bool {
	if _, err := time.Parse(time.RFC3339, f.Checked); err != nil || !firmwareText(f.BIOS, true) {
		return false
	}
	switch f.Maker {
	case "dell", "lenovo", "hp":
	default:
		return false
	}
	u := f.Latest
	if u == nil {
		return !f.Newer
	}
	if !firmwareText(u.Name, true) || !firmwareText(u.Version, false) || u.Size < 0 {
		return false
	}
	if _, err := time.Parse(time.DateOnly, u.Released); u.Released != "" && err != nil {
		return false
	}
	switch u.Importance {
	case "", "critical", "recommended", "optional":
		return true
	}
	return false
}

// firmwareText is a Firmware's text: at most MaxFirmwareText bytes of UTF-8, empty only when it may be.
func firmwareText(s string, empty bool) bool {
	return (empty || s != "") && len(s) <= MaxFirmwareText && utf8.ValidString(s)
}
