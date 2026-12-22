package agent_test

import (
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/agent/internal/winagent"
)

// TestBIOSUpdateLive fetches the newer BIOS this computer's maker's catalog lists as bios-update fetch does (v1.4,
// part 33d-1): the file from its maker, its hash and Authenticode signature checked by Windows, a Lenovo's package or
// an HP's SoftPaq unpacked (its own temporary folder, a job object; nothing run of it after), then cleared. Run by hand
// on Windows (the VM test told as a maker's model by WM_VM_SMBIOS, a real Dell, Lenovo or HP), as administrator:
// `WMANAGER_TEST_BIOS_UPDATE_LIVE=1 go test -run TestBIOSUpdateLive -v ./agent/internal/agent` (or its test program,
// built with GOOS=windows go test -c). WMANAGER_TEST_BIOS_INSTALL_ROOT (the test machine's only) runs the payload's
// install too.
func TestBIOSUpdateLive(t *testing.T) {
	if os.Getenv("WMANAGER_TEST_BIOS_UPDATE_LIVE") == "" {
		t.Skip("WMANAGER_TEST_BIOS_UPDATE_LIVE not set")
	}
	// A folder as the agent's, of a path without spaces (the user's temporary folder may have one)
	dir, err := os.MkdirTemp(`C:\ProgramData`, "wmanager-bios-update-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	a := &agent.Agent{Dir: dir, Log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		ReadComputer: winagent.ReadComputer, Unpack: winagent.UnpackCabinet, CheckSigned: winagent.CheckSigned,
		RunUnpack: winagent.RunUnpack, LockBIOSUpdate: winagent.BIOSUpdateLock}
	u, err := a.FetchBIOSUpdate(t.Context())
	t.Logf("%+v", u)
	if err != nil {
		t.Fatal(err)
	}
	if u.Newer {
		n := 0
		filepath.WalkDir(u.Dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && n < 40 {
				n++
				fi, _ := d.Info()
				t.Logf("%s (%d bytes)", strings.TrimPrefix(p, u.Dir), fi.Size())
			}
			return nil
		})
		if _, err := os.Stat(u.Program); err != nil {
			t.Errorf("the install's program: %v", err)
		}
		// The payload's install run as the service runs it (part 33d-2b), only when asked for: on the test machine
		// only, never a real computer's BIOS (the folder holding Install-BiosUpdate.ps1)
		if root := os.Getenv("WMANAGER_TEST_BIOS_INSTALL_ROOT"); root != "" {
			code, out, err := winagent.BIOSInstaller(filepath.Join(root, "x", "y"))(t.Context(), u)
			t.Logf("Install-BiosUpdate.ps1: exit %d, err %v, output %q", code, err, out)
		}
	}
	if err := a.ClearBIOSUpdate(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a.Dir, agent.BIOSUpdateDir)); err == nil {
		t.Error("not cleared")
	}
}
