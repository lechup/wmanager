//go:build !windows

// Command wm2fa runs the agent's side of v1.5's trials F1 to F8 on Windows (main_windows.go); elsewhere it has only
// `wm2fa fido-try <hidraw device>`, trial F3's CTAP2 tried with a key on the host first (fido_other.go), and trial
// F8's test CA (`ca-new`, `ca-issue`, `ca-crl`, pkica_other.go).
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "fido-try" {
		fidoTry(os.Args[2])
		return
	}
	if len(os.Args) > 1 && caMain(os.Args[1:]) {
		return
	}
	fmt.Fprintln(os.Stderr, "wm2fa: Windows only, or fido-try <hidraw device>, ca-new, ca-issue, ca-crl")
	os.Exit(1)
}
