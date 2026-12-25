//go:build !windows

// Command wm2fa runs the agent's side of trial F1 of v1.5 on Windows only (main_windows.go).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "wm2fa: Windows only")
	os.Exit(1)
}
