package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// stateWith is a state of the company under its newest admin list with the computers and files given.
func (c *company) stateWith(t *testing.T, serial int64, computers []verify.Computer, files map[string]string) verify.Signed {
	t.Helper()
	raw, err := verify.Marshal(verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: c.srv.Now().Truncate(time.Second),
		Company: c.chainID, Admins: int64(len(c.lists)), Serial: serial, Server: c.srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: computers, Files: files,
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerifiedCopy(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	me := []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}}
	list := srv.File(acme.admin, acme.id, []byte("vlc\n"))
	script := srv.File(acme.admin, acme.id, []byte("Write-Output 'office'\n"))
	other := srv.File(acme.admin, acme.id, []byte("Write-Output 'finance'\n"))
	files := map[string]string{"choco-reqs.txt": list, "groups/office/scripts/10-hello.ps1": script, "groups/finance/x.ps1": other}

	// Nothing held: nothing to apply, nothing to verify
	if a.Due() {
		t.Fatal("due with no state")
	}
	if _, err := Verify(a.Dir, a.Managed); !errors.Is(err, ErrCopy) {
		t.Fatalf("a copy with no state: %v", err)
	}

	// A state taken, then applied: its groups' files and the common list, nothing else
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 1, me, files))
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if !a.Due() {
		t.Fatal("not due after a state taken")
	}
	if ok, err := a.Apply(ctx); err != nil || !ok {
		t.Fatalf("applied: %v %v", ok, err)
	}
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(a.Managed, FilesFolder, filepath.FromSlash(p)))
		return string(b)
	}
	if read("choco-reqs.txt") != "vlc\n" || read("groups/office/scripts/10-hello.ps1") != "Write-Output 'office'\n" ||
		read("groups/finance/x.ps1") != "" {
		t.Fatal("the copy's files")
	}
	if a.Due() {
		t.Fatal("due once applied")
	}
	c, err := Verify(a.Dir, a.Managed)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Listed || !slices.Equal(c.Groups, []string{"office"}) || len(c.Files) != 2 || c.Serial != 1 || c.Name != "OFFICE-03" ||
		c.Settings.UpdateTime != "12:00" || c.Version.Name != "v1.0.0" {
		t.Fatalf("the view: %+v", c)
	}

	// A file changed on the disk isn't taken again: fetched
	os.WriteFile(filepath.Join(a.Managed, FilesFolder, "choco-reqs.txt"), []byte("evil\n"), 0o600)
	script2 := srv.File(acme.admin, acme.id, []byte("Write-Output 'office, again'\n"))
	files["groups/office/scripts/10-hello.ps1"] = script2
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 2, me, files))
	a.Step(ctx)
	if ok, err := a.Apply(ctx); err != nil || !ok {
		t.Fatalf("applied again: %v %v", ok, err)
	}
	if read("choco-reqs.txt") != "vlc\n" || read("groups/office/scripts/10-hello.ps1") != "Write-Output 'office, again'\n" {
		t.Fatal("the second copy's files")
	}

	// A state whose files can't be fetched keeps the copy before, and the record of it (the list it has already is
	// taken from the copy before; the new script has to come from the server)
	fresh := srv.File(acme.admin, acme.id, []byte("Write-Output 'new'\n"))
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 3, me, map[string]string{"choco-reqs.txt": list,
		"groups/office/new.ps1": fresh}))
	a.Step(ctx)
	working := a.Client
	broken, _ := client.New("https://127.0.0.1:1", newKey(t))
	a.Client = broken
	if _, err := a.Apply(ctx); err == nil {
		t.Fatal("applied without the server")
	}
	if c, err := Verify(a.Dir, a.Managed); err != nil || c.Serial != 2 {
		t.Fatalf("the copy before: %+v %v", c, err)
	}
	if !a.Due() {
		t.Fatal("not due after a failure")
	}
	a.Client = working
	if ok, err := a.Apply(ctx); err != nil || !ok {
		t.Fatalf("applied later: %v %v", ok, err)
	}
	if c, _ := Verify(a.Dir, a.Managed); c.Serial != 3 || len(c.Files) != 2 || read("groups/office/scripts/10-hello.ps1") != "" ||
		read("groups/office/new.ps1") != "Write-Output 'new'\n" {
		t.Fatalf("the third copy: %+v", c)
	}

	// An older copy put back, or a state.json changed, is refused: the record is in the agent's folder
	oldCopy := filepath.Join(t.TempDir(), "old")
	os.MkdirAll(oldCopy, 0o700)
	older, _ := os.ReadFile(filepath.Join(a.Managed, StateFile))
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 4, me, map[string]string{"choco-reqs.txt": list}))
	a.Step(ctx)
	a.Apply(ctx)
	if c, err := Verify(a.Dir, a.Managed); err != nil || c.Serial != 4 {
		t.Fatalf("the fourth copy: %+v %v", c, err)
	}
	os.WriteFile(filepath.Join(a.Managed, StateFile), older, 0o600)
	if _, err := Verify(a.Dir, a.Managed); !errors.Is(err, ErrCopy) {
		t.Fatalf("an older copy put back: %v", err)
	}
	os.WriteFile(filepath.Join(a.Managed, StateFile), []byte(strings.Replace(string(older), `"serial":3`, `"serial":4`, 1)), 0o600)
	if _, err := Verify(a.Dir, a.Managed); !errors.Is(err, ErrCopy) {
		t.Fatalf("a changed state.json: %v", err)
	}

	// A swap cut short: the copy before is put back before the next one is made
	a.Managed = filepath.Join(t.TempDir(), "managed")
	os.Remove(filepath.Join(a.Dir, AppliedFile))
	a.Apply(ctx)
	os.Rename(a.Managed, a.Managed+".old")
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 5, me, map[string]string{"choco-reqs.txt": list}))
	a.Step(ctx)
	if ok, err := a.Apply(ctx); err != nil || !ok {
		t.Fatalf("applied after a swap cut short: %v %v", ok, err)
	}
	if _, err := os.Stat(a.Managed + ".old"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the copy before stayed aside")
	}
}

// A computer the state doesn't list gets default_new's groups only, and not the common list.
func TestVerifiedCopyNotListed(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	list := srv.File(acme.admin, acme.id, []byte("vlc\n"))
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 1, []verify.Computer{}, map[string]string{"choco-reqs.txt": list}))
	a.Step(ctx)
	if _, err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := Verify(a.Dir, a.Managed)
	if err != nil || c.Listed || len(c.Groups) != 0 || len(c.Files) != 0 || c.Name != "" {
		t.Fatalf("not listed: %+v %v", c, err)
	}
}
