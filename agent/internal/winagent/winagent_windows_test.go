package winagent

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/internal/tpmkey"
)

// The folder made, secured and checked; then what makes it untrusted: another account let in, a link in it, a link
// on the way to it.
func TestFolder(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "wmanager", "state", "agent")
	if err := ensureUnder(base, dir, "identity.json"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "held.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckFolder(dir); err != nil {
		t.Fatalf("the folder as made: %v", err)
	}
	// Made again: what was there without an identity is removed
	if err := ensureUnder(base, dir, "identity.json"); err != nil {
		t.Fatalf("made again: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "held.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file found without an identity was kept")
	}

	// Users let in on a file
	f := filepath.Join(dir, "held.json")
	os.WriteFile(f, []byte("{}"), 0o600)
	if out, err := exec.Command("icacls", f, "/grant", "*S-1-5-32-545:(R)").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	if err := CheckFolder(dir); !errors.Is(err, ErrFolder) {
		t.Fatalf("a file Users may read: %v", err)
	}
	os.Remove(f)

	// A junction in the folder
	other := t.TempDir()
	j := filepath.Join(dir, "elsewhere")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, other).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if err := CheckFolder(dir); !errors.Is(err, ErrFolder) {
		t.Fatalf("a junction in the folder: %v", err)
	}
	if err := RemoveFolder(j); !errors.Is(err, ErrFolder) {
		t.Fatalf("removing a junction as the folder: %v", err)
	}
	os.Remove(j)

	// A junction on the way: a user's folder put where wmanager's would be
	base2 := t.TempDir()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(base2, "wmanager"), other).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if err := ensureUnder(base2, filepath.Join(base2, "wmanager", "state", "agent"), "identity.json"); !errors.Is(err, ErrFolder) {
		t.Fatalf("a junction on the way: %v", err)
	}
	entries, _ := os.ReadDir(other)
	if len(entries) != 0 {
		t.Fatal("something was made through the junction")
	}

	// A folder on the way made by someone else (here: the test's own account, not the administrators')
	base3 := t.TempDir()
	os.Mkdir(filepath.Join(base3, "wmanager"), 0o755)
	if err := ensureUnder(base3, filepath.Join(base3, "wmanager", "state", "agent"), "identity.json"); !errors.Is(err, ErrFolder) {
		t.Fatalf("a folder on the way owned by another: %v", err)
	}
	// A folder on the way the users may write
	base4 := t.TempDir()
	if _, err := mkdirSecured(filepath.Join(base4, "wmanager"), "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)"); err != nil {
		t.Fatal(err)
	}
	if err := ensureUnder(base4, filepath.Join(base4, "wmanager", "state", "agent"), "identity.json"); !errors.Is(err, ErrFolder) {
		t.Fatalf("a folder on the way the users may write: %v", err)
	}
	// The folders on the way made as wmanager's scripts make them: the administrators', the users read only
	for _, p := range []string{filepath.Join(base, "wmanager"), filepath.Join(base, "wmanager", "state")} {
		if err := ownedByAdmins(p, false); err != nil {
			t.Fatal(err)
		}
		if err := othersCantChange(p); err != nil {
			t.Fatal(err)
		}
	}

	// Outside the base
	if err := ensureUnder(base, filepath.Join(other, "agent"), "identity.json"); err == nil {
		t.Fatal("a folder outside ProgramData")
	}
	if err := RemoveFolder(dir); err != nil {
		t.Fatal(err)
	}
}

// What an enrollment writes is owned by the administrators.
func TestOwnFiles(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "agent")
	if _, err := mkdirSecured(dir, folderSDDL); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "identity.json")
	os.WriteFile(f, []byte("{}"), 0o600)
	if err := OwnFiles(dir); err != nil {
		t.Fatal(err)
	}
	if err := ownedByAdmins(f, false); err != nil {
		t.Fatal(err)
	}
	if err := CheckFolder(dir); err != nil {
		t.Fatal(err)
	}
}

// The running program's file, held: it can't be renamed meanwhile, and its copy is the same bytes.
func TestHoldSelf(t *testing.T) {
	self, err := HoldSelf()
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	if err := os.Rename(self.Name(), self.Name()+".other"); err == nil {
		os.Rename(self.Name()+".other", self.Name())
		t.Fatal("renamed while held")
	}
	dst := filepath.Join(t.TempDir(), "copy.exe")
	if err := copyFrom(self, dst); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(self.Name())
	b, _ := os.ReadFile(dst)
	if !bytes.Equal(a, b) {
		t.Fatal("the copy differs")
	}
}

func TestFolderPath(t *testing.T) {
	dir, err := Folder()
	if err != nil || !strings.HasSuffix(strings.ToLower(dir), `\programdata\wmanager\state\agent`) {
		t.Fatalf("%q %v", dir, err)
	}
}

// The computer's key: made once (in software where there is no TPM), the same one opened again, then deleted. It
// is a machine key of the real name, so this runs only where asked (CI, a test machine).
func TestKey(t *testing.T) {
	if os.Getenv("WMANAGER_TEST_MACHINE") != "1" {
		t.Skip("WMANAGER_TEST_MACHINE=1, as an administrator: it makes and deletes the machine's agent key")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("WMANAGER_TEST_MACHINE=1 needs an administrator")
	}
	DeleteKey()
	k, tpmErr, err := KeyForEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("key store %s (TPM: %v)", k.Provider, tpmErr)
	pub := k.Public()
	store := k.Provider
	k.Close()
	again, _, err := KeyForEnrollment()
	if err != nil || !again.Public().Equal(pub) {
		t.Fatalf("the same key again: %v", err)
	}
	again.Close()
	opened, err := OpenKey(store)
	if err != nil || !opened.Public().Equal(pub) {
		t.Fatalf("opened by its store: %v", err)
	}
	opened.Close()
	if _, err := OpenKey("Another Provider"); err == nil {
		t.Fatal("a key store wmanager-agent doesn't use")
	}
	// A key of the name that others may use isn't the agent's: refused when opened, replaced at an enrollment
	opened, _ = tpmkey.Open(store, KeyName)
	if err := opened.SetSecurity("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;BU)"); err != nil {
		t.Fatal(err)
	}
	opened.Close()
	if _, err := OpenKey(store); !errors.Is(err, ErrForeignKey) {
		t.Fatalf("a key the users may use: %v", err)
	}
	fresh, _, err := KeyForEnrollment()
	if err != nil || fresh.Public().Equal(pub) {
		t.Fatalf("a foreign key replaced: %v", err)
	}
	fresh.Close()
	if err := DeleteKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenKey(store); err == nil {
		t.Fatal("the key is still there")
	}
}

func TestLogFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	l := &LogFile{Path: p}
	line := bytes.Repeat([]byte("x"), 1<<20)
	for i := 0; i < 15; i++ {
		if _, err := l.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	a, _ := os.Stat(p)
	b, _ := os.Stat(p + ".1")
	if a == nil || b == nil || a.Size() > MaxLog || b.Size() > MaxLog || a.Size()+b.Size() != 15<<20 {
		t.Fatalf("the log and the one before: %v %v", a, b)
	}
}
