package winagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/internal/tpmkey"
)

// The folder made, secured and checked; then what makes it untrusted: another account let in, a link in it, a link
// on the way to it.
func TestFolder(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "wmanager", "state", "agent")
	if err := ensureUnder(base, dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "held.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckFolder(dir); err != nil {
		t.Fatalf("the folder as made: %v", err)
	}
	// Made again: what is there is kept while all of it is SYSTEM's and the administrators' only
	if err := ensureUnder(base, dir); err != nil {
		t.Fatalf("made again: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "held.json")); err != nil {
		t.Fatal("a file of the folder's own was removed")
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
	// ... and then the folder, made again, is emptied
	if err := ensureUnder(base, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file Users may read was kept")
	}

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
	if err := ensureUnder(base2, filepath.Join(base2, "wmanager", "state", "agent")); !errors.Is(err, ErrFolder) {
		t.Fatalf("a junction on the way: %v", err)
	}
	entries, _ := os.ReadDir(other)
	if len(entries) != 0 {
		t.Fatal("something was made through the junction")
	}

	// A folder on the way made by someone else (here: the test's own account, not the administrators')
	base3 := t.TempDir()
	os.Mkdir(filepath.Join(base3, "wmanager"), 0o755)
	if err := ensureUnder(base3, filepath.Join(base3, "wmanager", "state", "agent")); !errors.Is(err, ErrFolder) {
		t.Fatalf("a folder on the way owned by another: %v", err)
	}
	// A folder on the way the users may write
	base4 := t.TempDir()
	if _, err := mkdirSecured(filepath.Join(base4, "wmanager"), "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)"); err != nil {
		t.Fatal(err)
	}
	if err := ensureUnder(base4, filepath.Join(base4, "wmanager", "state", "agent")); !errors.Is(err, ErrFolder) {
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
	if err := ensureUnder(base, filepath.Join(other, "agent")); err == nil {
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
	other := filepath.Join(dir, "other.txt")
	os.WriteFile(other, []byte("x"), 0o600)
	if err := OwnFiles(dir); err != nil {
		t.Fatal(err)
	}
	os.Remove(other) // not the agent's: not taken over (its owner is the test's, as written)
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

// The computer's key: made once (in software where there is no TPM, by the tests' leave alone), the same one opened
// again, then deleted; with no TPM and no such leave, none made (ErrNoTPM). It is a machine key of the real name, so
// this runs only where asked (CI, a test machine).
func TestKey(t *testing.T) {
	if os.Getenv("WMANAGER_TEST_MACHINE") != "1" {
		t.Skip("WMANAGER_TEST_MACHINE=1, as an administrator: it makes and deletes the machine's agent key")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("WMANAGER_TEST_MACHINE=1 needs an administrator")
	}
	DeleteKey()
	dir := filepath.Join(t.TempDir(), "agent")
	if _, err := mkdirSecured(dir, folderSDDL); err != nil {
		t.Fatal(err)
	}
	k, tpmErr, err := KeyForEnrollment(dir)
	switch {
	case errors.Is(err, ErrNoTPM):
		if tpmErr == nil || k != nil {
			t.Fatalf("no TPM: %v %v", tpmErr, k)
		}
		if _, err := os.Stat(filepath.Join(dir, KeyFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("no TPM, the key's record written:", err)
		}
		t.Logf("no TPM (%v): refused; the rest in software", tpmErr)
		softwareKeys = true
		defer func() { softwareKeys = false }()
		k, tpmErr, err = KeyForEnrollment(dir)
	case err == nil && k.Provider != tpmkey.PlatformProvider:
		t.Fatalf("made in %s with no leave", k.Provider)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("key store %s (TPM: %v)", k.Provider, tpmErr)
	pub := k.Public()
	store := k.Provider
	k.Close()
	// Run again (the answer lost): the key the folder names
	again, _, err := KeyForEnrollment(dir)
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
	// A key of the name the folder doesn't name (a leftover, or a user's): deleted, and a new one made
	os.Remove(filepath.Join(dir, KeyFile))
	fresh, _, err := KeyForEnrollment(dir)
	if err != nil || fresh.Public().Equal(pub) {
		t.Fatalf("a key the folder doesn't name, replaced: %v", err)
	}
	fresh.Close()
	// A key in software the folder names (made before a TPM was needed), without the leave: deleted, not taken; a key
	// in the TPM made in its place where there is one, else none
	if old, err := tpmkey.Open(tpmkey.SoftwareProvider, KeyName); err == nil { // where there is no TPM, fresh's
		if err := old.Delete(); err != nil {
			t.Fatal(err)
		}
	}
	soft, err := tpmkey.CreateSecured(tpmkey.SoftwareProvider, KeyName, keySDDL)
	if err != nil {
		t.Fatal(err)
	}
	id, err := keyID(soft)
	soft.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeKeyRecord(dir, keyRecord{Store: tpmkey.SoftwareProvider, Computer: id}); err != nil {
		t.Fatal(err)
	}
	softwareKeys = false
	k, _, err = KeyForEnrollment(dir)
	switch {
	case store == tpmkey.SoftwareProvider && (!errors.Is(err, ErrNoTPM) || k != nil):
		t.Fatalf("no TPM, a software key taken without the leave: %v", err)
	case store == tpmkey.PlatformProvider && (err != nil || k.Provider != tpmkey.PlatformProvider):
		t.Fatalf("a TPM: not a key in it: %v", err)
	}
	if k != nil {
		k.Close()
	}
	if _, err := OpenKey(tpmkey.SoftwareProvider); !errors.Is(err, tpmkey.ErrNotFound) {
		t.Fatalf("the software key left: %v", err)
	}
	// A key in software of the name besides the one in the TPM the folder names: deleted too
	if store == tpmkey.PlatformProvider {
		again, err := tpmkey.CreateSecured(tpmkey.SoftwareProvider, KeyName, keySDDL)
		if err != nil {
			t.Fatal(err)
		}
		again.Close()
		if k, _, err := KeyForEnrollment(dir); err != nil || k.Provider != tpmkey.PlatformProvider {
			t.Fatalf("the TPM's key the folder names: %v", err)
		} else {
			k.Close()
		}
		if _, err := OpenKey(tpmkey.SoftwareProvider); !errors.Is(err, tpmkey.ErrNotFound) {
			t.Fatalf("a software key beside the TPM's left: %v", err)
		}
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

// The notice's choice is its exit code, taken once; a process ended without one is no choice, and is gone. The
// notice noted in the agent's folder is found again by an agent started again: by its id and its start, not another
// process given that id since.
func TestNoticeChoice(t *testing.T) {
	cmd := filepath.Join(os.Getenv("SystemRoot"), `System32\cmd.exe`)
	start := func(args ...string) windows.Handle {
		t.Helper()
		c := exec.Command(cmd, args...)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, uint32(c.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		go c.Wait()
		return h
	}
	n := &Notice{Dir: t.TempDir()}
	h := start("/c", "exit 11")
	windows.WaitForSingleObject(h, 10000)
	n.process = h
	if c, ok := n.Choice(); !ok || c != "1h" {
		t.Fatalf("exit 11: %q %v", c, ok)
	}
	if _, ok := n.Choice(); ok {
		t.Fatal("the choice taken twice")
	}
	if n.Alive() {
		t.Fatal("an ended notice alive")
	}
	n.End()
	h = start("/c", "exit 1")
	windows.WaitForSingleObject(h, 10000)
	n.process = h
	if _, ok := n.Choice(); ok {
		t.Fatal("exit 1 taken as a choice")
	}
	n.End()

	// Noted and found again by an agent started again; with another start time, not
	h = start("/c", "ping -n 30 127.0.0.1 >nul")
	pid, _ := windows.GetProcessId(h)
	at, _ := created(h)
	defer windows.TerminateProcess(h, 1)
	write := func(rec noticeRecord) {
		b, _ := json.Marshal(rec)
		os.WriteFile(filepath.Join(n.Dir, "notice.json"), b, 0o600)
	}
	write(noticeRecord{PID: pid, Created: at})
	again := &Notice{Dir: n.Dir}
	if !again.Alive() || again.process == 0 {
		t.Fatal("the noted notice not found again")
	}
	again.process = 0
	write(noticeRecord{PID: pid, Created: at + 1})
	if again.Alive() {
		t.Fatal("a process of another start taken for the notice")
	}
	os.Remove(filepath.Join(n.Dir, "notice.json"))
	if fresh := (&Notice{Dir: n.Dir}); !fresh.Alive() {
		t.Fatal("none noted: taken to be there, as before")
	}
}

// A lost computer's steps run as the agent runs them: the built-in script reads in Windows PowerShell 5.1, a call's
// output comes back, and an error's message with it.
func TestLostRunner(t *testing.T) {
	l := LostSteps{Dir: t.TempDir()}
	out, err := l.run(context.Background(), "[Console]::Out.Write((Get-Command Get-WmLostVolume).Name + ' ' + (Get-Command Lock-WmNeverSent).Name + ' ' + 'zażółć')")
	if err != nil || out != "Get-WmLostVolume Lock-WmNeverSent zażółć" {
		t.Fatalf("the script: %q %v", out, err)
	}
	if _, err := l.run(context.Background(), "throw 'the step failed (the test''s): błąd'"); err == nil || !strings.Contains(err.Error(), "the step failed (the test's): błąd") {
		t.Fatalf("an error: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(l.Dir, "lost-step-*.ps1")); len(left) > 0 {
		t.Fatalf("the step's script left: %v", left)
	}
}

// The security events read as the agent reads them (an administrator's run, as CI's): a first read sets the
// bookmarks, with no event; a failed sign-in after them (the audit of Logon's failures on, as the payload has it)
// given, the name tried masked as no account.
func TestReadSecurityEvents(t *testing.T) {
	ctx := context.Background()
	if out, err := exec.Command("auditpol", "/set", "/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}", "/failure:enable").CombinedOutput(); err != nil {
		t.Fatalf("auditpol: %v %s", err, out)
	}
	first, err := ReadSecurityEvents(ctx, map[string]int64{}, 50)
	if err != nil || len(first.Events) != 0 || first.Bookmarks["Security"] == 0 {
		t.Fatalf("the first read: %+v %v", first, err)
	}
	// A network sign-in of a name no account has (LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT)
	logon := windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")
	user, _ := windows.UTF16PtrFromString("wm-no-such-account-7")
	domain, _ := windows.UTF16PtrFromString(".")
	pass, _ := windows.UTF16PtrFromString("not-a-password")
	var token windows.Handle
	if r, _, _ := logon.Call(uintptr(unsafe.Pointer(user)), uintptr(unsafe.Pointer(domain)), uintptr(unsafe.Pointer(pass)), 3, 0,
		uintptr(unsafe.Pointer(&token))); r != 0 {
		windows.CloseHandle(token)
		t.Fatal("signed in a name no account has")
	}
	var got []string
	for range 20 { // the log written a moment later
		next, err := ReadSecurityEvents(ctx, first.Bookmarks, 50)
		if err != nil {
			t.Fatalf("a read after them: %v", err)
		}
		got = nil
		for _, e := range next.Events {
			if e.Kind == "signin_failed" && e.Fields["logon_type"] == "3" {
				got = append(got, e.Fields["account"])
			}
		}
		if len(got) > 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if len(got) == 0 || got[len(got)-1] != "(not an account)" {
		t.Fatalf("the failed sign-in: %q", got)
	}
}
