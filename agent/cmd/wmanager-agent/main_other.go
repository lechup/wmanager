//go:build !windows

// Command wmanager-agent is the agent of a computer managed by wmanager (docs/agent.md). It runs on Windows only;
// its parts that don't depend on Windows are tested everywhere (agent/internal).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "wmanager-agent runs on Windows")
	os.Exit(1)
}
