// Command fakeagent stands for wmanager-agent in CI's integration tests of the payload on Windows
// (tests/Agent.Integration.Tests.ps1, decided 2026-12-01): `verify` prints the view the test wrote
// (C:\wm-ci\view.json), as the real agent prints the computer's view of its verified copy; it fails, as the real one
// does, when there is none. Anything else does nothing.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "verify" {
		b, err := os.ReadFile(`C:\wm-ci\view.json`)
		if err != nil {
			fmt.Fprintln(os.Stderr, "wmanager-agent verify: no state applied (the test wrote no view)")
			os.Exit(1)
		}
		os.Stdout.Write(b)
	}
}
