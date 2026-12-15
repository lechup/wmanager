package winagent

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// The uninstall's end (v1.3, 26c): wmanager's folder emptied and kept, its security wmanager's (the administrators',
// protected); a junction in it removed, not what it points to; one not there made so; a link for it refused.
func TestEmptyRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "wmanager")
	if err := os.MkdirAll(filepath.Join(root, "state", "agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, "Invoke-Logon.ps1"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(root, "state", "agent", "held.json"), []byte("{}"), 0o600)
	other := t.TempDir()
	keep := filepath.Join(other, "keep.txt")
	os.WriteFile(keep, []byte("x"), 0o600)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(root, "elsewhere"), other).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if err := EmptyRoot(root); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("the folder after: %v %v", entries, err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("what a junction in it points to: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(root, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	control, _, _ := sd.Control()
	if !owner.Equals(adminsSID) || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("the folder's security: %s", sd)
	}
	if err := othersCantChange(root); err != nil {
		t.Fatal(err)
	}

	// Not there: made so
	none := filepath.Join(t.TempDir(), "wmanager")
	if err := EmptyRoot(none); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(none); err != nil || !fi.IsDir() {
		t.Fatalf("not there before: %v", err)
	}

	// A link for the folder
	link := filepath.Join(t.TempDir(), "wmanager")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, other).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if err := EmptyRoot(link); !errors.Is(err, ErrFolder) {
		t.Fatalf("a link for the folder: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("what the link points to: %v", err)
	}
}

// The built-in removal of the payload's VPN tunnels runs in Windows PowerShell: with nothing of wmanager's (no
// payload's scripts in the folder, no tunnel service of it), nothing to do and no error.
func TestRemoveTunnelsNone(t *testing.T) {
	if err := RemoveTunnels(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}
