package winagent

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetSystemPowerStatus = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemPowerStatus")

// OnMains says whether the computer runs on mains power (v1.4: a network's work prefers such a computer): its AC
// line online, or a computer without a battery (a desktop, most virtual machines), whatever its AC line says.
func OnMains() (bool, error) {
	var s systemPowerStatus
	if r, _, err := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&s))); r == 0 {
		return false, fmt.Errorf("GetSystemPowerStatus: %w", err)
	}
	return s.ACLineStatus == 1 || s.BatteryFlag != 255 && s.BatteryFlag&128 != 0, nil
}

// BIOSPower says whether the computer's power lets its BIOS be updated (v1.4, part 33d-2): on mains power (OnMains),
// its battery charged to agent.BIOSMinCharge at least, a charge not known taken as enough (Install-BiosUpdate.ps1 reads
// it the same way).
func BIOSPower() (bool, error) {
	var s systemPowerStatus
	if r, _, err := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&s))); r == 0 {
		return false, fmt.Errorf("GetSystemPowerStatus: %w", err)
	}
	return biosPowerOK(s), nil
}
