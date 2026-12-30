//go:build !windows

// Command wmactivity runs trial S1 of v1.5 on Windows only (main_windows.go).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "wmactivity: Windows only")
	os.Exit(1)
}
