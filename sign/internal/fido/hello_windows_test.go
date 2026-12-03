package fido

import (
	"os"
	"testing"
)

// TestWindowsHello is the trial of Windows Hello (docs/trials.md, trial 1; stage 2c): on a Windows with Hello set
// up, in the session of the person at its screen (Windows' dialog shows there; the PIN typed on it), a signing key
// is made as wmanager-sign key makes one (the relying party wmanager-sign.invalid, a registration's client data),
// then a statement's hash signed as wmanager-sign signs one, and the signature checked as the agent checks it. It
// runs only when asked: WMANAGER_HELLO=1, e.g. GOOS=windows go test -c ./sign/internal/fido, then
// fido.test.exe -test.run TestWindowsHello -test.v on the machine.
func TestWindowsHello(t *testing.T) {
	if os.Getenv("WMANAGER_HELLO") == "" {
		t.Skip("WMANAGER_HELLO=1 on a Windows with Windows Hello set up, at its screen")
	}
	trialKey(t, "wmanager-sign trial", func(Device) string { return "" })
}
