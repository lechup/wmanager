package agent_test

import (
	"log/slog"
	"os"
	"testing"

	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/agent/internal/winagent"
)

// TestFirmwareLive reads this computer's maker's real catalog as the agent does (v1.4, part 33a): Windows read, the
// catalog downloaded from its maker, a cabinet's signature checked and unpacked by Windows. Run by hand on Windows
// (the VM test, a real Dell, Lenovo or HP), as administrator: `WMANAGER_TEST_FIRMWARE_LIVE=1 go test -run
// TestFirmwareLive -v ./agent/internal/agent` (or its test program, built with GOOS=windows go test -c).
func TestFirmwareLive(t *testing.T) {
	if os.Getenv("WMANAGER_TEST_FIRMWARE_LIVE") == "" {
		t.Skip("WMANAGER_TEST_FIRMWARE_LIVE not set")
	}
	a := &agent.Agent{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		ReadComputer: winagent.ReadComputer, Unpack: winagent.UnpackCabinet}
	state, failed := a.ReadFirmwareOnce(t.Context())
	t.Log(state)
	if failed != "" {
		t.Fatal(failed)
	}
	state, failed = a.ReadFirmwareOnce(t.Context()) // again: asked only if it changed
	t.Log(state)
	if failed != "" {
		t.Fatal(failed)
	}
}
