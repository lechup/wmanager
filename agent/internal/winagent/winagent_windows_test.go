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

	// Outside the base
	if err := ensureUnder(base, filepath.Join(other, "agent"), "identity.json"); err == nil {
		t.Fatal("a folder outside ProgramData")
	}
	if err := RemoveFolder(dir); err != nil {
		t.Fatal(err)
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
