package winagent

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The uninstall's end (v1.3, 26c): wmanager's folder taken as it is, its check not kept out by somebody holding it
// open (emptying it is, while they do: docs/agent.md); its scripts trusted when they are the administrators' only;
// emptied and kept, its security wmanager's (the administrators', protected); a junction in it removed, not what it
// points to.
func TestClaimRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "wmanager")
	if err := ensureUnder(filepath.Dir(root), filepath.Join(root, "state", "agent")); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(root, "lib"), 0o700)
	os.WriteFile(filepath.Join(root, "lib", "Profiles.ps1"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(root, "Invoke-Logon.ps1"), []byte("x"), 0o600)
	// The administrators' as the payload's installer leaves them (a new file is its creator's where UAC is off)
	if out, err := exec.Command("icacls", filepath.Join(root, "lib"), "/setowner", "*S-1-5-32-544", "/T").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	other := t.TempDir()
	keep := filepath.Join(other, "keep.txt")
	os.WriteFile(keep, []byte("x"), 0o600)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(root, "elsewhere"), other).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	// Held open by somebody else, sharing nothing: no hindrance to checking it
	name, _ := windows.UTF16PtrFromString(root)
	h, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ClaimRoot(root)
	windows.CloseHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	if c.Aside != "" {
		t.Fatalf("wmanager's folder put aside: %s", c.Aside)
	}
	// Its scripts: trusted while none others may change
	if lib, err := c.Lib(); err != nil || lib != filepath.Join(root, "lib") {
		t.Fatalf("the scripts: %q %v", lib, err)
	}
	if out, err := exec.Command("icacls", filepath.Join(root, "lib", "Profiles.ps1"), "/grant", "*S-1-5-32-545:(M)").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	if lib, err := c.Lib(); lib != "" || !errors.Is(err, ErrFolder) {
		t.Fatalf("a script Users may change: %q %v", lib, err)
	}
	if err := c.Empty(); err != nil {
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
	c2, err := ClaimRoot(none)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(none); err != nil || !fi.IsDir() || c2.Aside != "" {
		t.Fatalf("not there before: %v %q", err, c2.Aside)
	}
	if lib, err := c2.Lib(); lib != "" || err != nil {
		t.Fatalf("no scripts: %q %v", lib, err)
	}
}

// A folder there that isn't wmanager's (one others may change, a link) is put aside, a new one made, what a link
// pointed to left as it was.
func TestClaimRootNotOurs(t *testing.T) {
	weak := filepath.Join(t.TempDir(), "wmanager")
	os.MkdirAll(filepath.Join(weak, "lib"), 0o700)
	if out, err := exec.Command("icacls", weak, "/grant", "*S-1-5-32-545:(OI)(CI)(M)").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	c, err := ClaimRoot(weak)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.Aside, weak+".untrusted-") {
		t.Fatalf("aside: %q", c.Aside)
	}
	if _, err := os.Stat(filepath.Join(c.Aside, "lib")); err != nil {
		t.Fatalf("what was in it: %v", err)
	}
	if err := othersCantChange(weak); err != nil {
		t.Fatalf("the new folder: %v", err)
	}
	if lib, err := c.Lib(); lib != "" || err != nil {
		t.Fatalf("the new folder's scripts: %q %v", lib, err)
	}

	other := t.TempDir()
	keep := filepath.Join(other, "keep.txt")
	os.WriteFile(keep, []byte("x"), 0o600)
	link := filepath.Join(t.TempDir(), "wmanager")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, other).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	c, err = ClaimRoot(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Empty(); err != nil {
		t.Fatal(err)
	}
	if c.Aside == "" || notLink(link) != nil {
		t.Fatalf("a link for the folder: aside %q, %v", c.Aside, notLink(link))
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("what the link pointed to: %v", err)
	}
}

// The built-in removal of the payload's network profiles runs in Windows PowerShell: with nothing of wmanager's (no
// payload's scripts, no tunnel service of it, no registry key), nothing to do and no error. Not run where the
// payload's registry key is (a computer with wmanager): the run clears it.
func TestRemoveProfilesNone(t *testing.T) {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\wmanager`, registry.QUERY_VALUE); err == nil {
		k.Close()
		t.Skip("wmanager's registry key is on this computer")
	}
	if err := RemoveProfiles(t.TempDir(), ""); err != nil {
		t.Fatal(err)
	}
}
