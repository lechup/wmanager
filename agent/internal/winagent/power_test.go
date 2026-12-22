package winagent

import "testing"

// A BIOS update's power, as Install-BiosUpdate.ps1 reads it too (ConvertTo-WmPowerStatus).
func TestBIOSPowerOK(t *testing.T) {
	for _, c := range []struct {
		line, flag, percent byte
		ok                  bool
	}{
		{1, 1, 80, true},      // on mains, charged
		{1, 8, 50, true},      // charging, at the threshold
		{1, 8, 49, false},     // charging, under it
		{1, 1, 255, true},     // its charge not known
		{0, 1, 90, false},     // on battery
		{255, 1, 90, false},   // mains not known
		{0, 128, 255, true},   // no battery: mains only
		{255, 128, 255, true}, // no battery, mains not known
		{0, 255, 255, false},  // its battery not known: there, off mains
		{1, 255, 255, true},   // its battery not known, on mains
	} {
		s := systemPowerStatus{ACLineStatus: c.line, BatteryFlag: c.flag, BatteryLifePercent: c.percent}
		if got := biosPowerOK(s); got != c.ok {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
