package winagent

import "github.com/lechup/wmanager/agent/internal/agent"

// systemPowerStatus is Windows' SYSTEM_POWER_STATUS.
type systemPowerStatus struct {
	ACLineStatus        byte // 0 offline, 1 online, 255 unknown
	BatteryFlag         byte // 128: no system battery; 255 unknown
	BatteryLifePercent  byte // 0 to 100; 255 unknown
	SystemStatusFlag    byte
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

// biosPowerOK reads Windows' power status for a BIOS update (BIOSPower): on mains power (a computer without a battery
// is), its battery charged to agent.BIOSMinCharge at least, a charge not known taken as enough.
func biosPowerOK(s systemPowerStatus) bool {
	noBattery := s.BatteryFlag != 255 && s.BatteryFlag&128 != 0
	if s.ACLineStatus != 1 && !noBattery {
		return false
	}
	return noBattery || s.BatteryLifePercent == 255 || int(s.BatteryLifePercent) >= agent.BIOSMinCharge
}
