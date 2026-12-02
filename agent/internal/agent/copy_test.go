package agent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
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
	// The newest state's statement with a byte changed: its signature doesn't check
	newest, _ := json.Marshal(*a.Held.State)
	var changed verify.Signed
	json.Unmarshal(newest, &changed)
	changed.Statement = []byte(strings.Replace(string(changed.Statement), `"serial":4`, `"serial":5`, 1))
	raw, _ := json.Marshal(changed)
	os.WriteFile(filepath.Join(a.Managed, StateFile), raw, 0o600)
	if _, err := Verify(a.Dir, a.Managed); !errors.Is(err, ErrCopy) {
		t.Fatalf("a changed state.json: %v", err)
	}
	// The copy not the one applied any more: due, and written again
	if !a.Due() {
		t.Fatal("not due with the copy changed")
	}
	os.RemoveAll(a.Managed)
	if ok, err := a.Apply(ctx); err != nil || !ok {
		t.Fatalf("the copy removed, written again: %v %v", ok, err)
	}
	if c, err := Verify(a.Dir, a.Managed); err != nil || c.Serial != 4 {
		t.Fatalf("written again: %+v %v", c, err)
	}

	// A swap cut short: the copy before is put back before the next one is made
	a.Managed = filepath.Join(t.TempDir(), "managed")
	os.Remove(filepath.Join(a.Dir, AppliedFile))
	a.Apply(ctx)
	os.Rename(a.Managed, a.Managed+".old-1")
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 5, me, map[string]string{"choco-reqs.txt": list}))
	a.Step(ctx)
	if ok, err := a.Apply(ctx); err != nil || !ok {
		t.Fatalf("applied after a swap cut short: %v %v", ok, err)
	}
	if olds, _ := filepath.Glob(a.Managed + ".old-*"); len(olds) != 0 {
		t.Fatalf("copies set aside stayed: %v", olds)
	}
}

// failing fails the fetches of one file, and counts every file fetched.
type failing struct {
	base    http.RoundTripper
	hash    string
	fetched map[string]int
}

func (f *failing) RoundTrip(r *http.Request) (*http.Response, error) {
	if h, ok := strings.CutPrefix(r.URL.Path, "/api/agent/v1/files/"); ok {
		f.fetched[h]++
		if h == f.hash {
			return nil, errors.New("withheld")
		}
	}
	return f.base.RoundTrip(r)
}

// A file withheld: those fetched before it are kept for the next attempt, not fetched again; the swap waits for
// its lock; Run applies the state held on its own.
func TestVerifiedCopyAttempts(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	me := []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}}
	big := srv.File(acme.admin, acme.id, []byte("a large installer, say\n"))
	small := srv.File(acme.admin, acme.id, []byte("Write-Output 'last'\n"))
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 1, me, map[string]string{"groups/office/a-setup.exe": big,
		"groups/office/z.ps1": small}))
	a.Step(ctx)
	tr := &failing{base: a.Client.HTTP.Transport, hash: small, fetched: map[string]int{}}
	a.Client.HTTP.Transport = tr
	for range 3 {
		if _, err := a.Apply(ctx); err == nil {
			t.Fatal("applied with a file withheld")
		}
	}
	if tr.fetched[big] != 1 || tr.fetched[small] != 3 {
		t.Fatalf("fetched: %v", tr.fetched)
	}
	// The lock refused: nothing swapped, nothing fetched again
	tr.hash = ""
	locked := errors.New("a run holds it")
	a.SwapLock = func() (func(), error) { return nil, locked }
	if _, err := a.Apply(ctx); !errors.Is(err, locked) {
		t.Fatalf("swapped without the lock: %v", err)
	}
	if _, err := Verify(a.Dir, a.Managed); !errors.Is(err, ErrCopy) {
		t.Fatalf("a copy without the lock: %v", err)
	}
	held := 0
	a.SwapLock = func() (func(), error) { held++; return func() { held-- }, nil }
	if ok, err := a.Apply(ctx); err != nil || !ok || held != 0 {
		t.Fatalf("applied with the lock: %v %v %d", ok, err, held)
	}
	if tr.fetched[big] != 1 || tr.fetched[small] != 4 {
		t.Fatalf("fetched: %v", tr.fetched)
	}

	// Run applies a newer state on its own
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 2, me, map[string]string{"groups/office/z.ps1": small}))
	ctx2, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { a.Run(ctx2); close(done) }()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := Verify(a.Dir, a.Managed); err == nil && c.Serial == 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	if c, err := Verify(a.Dir, a.Managed); err != nil || c.Serial != 2 || len(c.Files) != 1 {
		t.Fatalf("Run didn't apply: %+v %v", c, err)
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

// A stage left by an attempt for another state: a group renamed in its case only, a file become a folder. What
// the state doesn't name as written is removed before its files are placed.
func TestVerifiedCopyStageLeft(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	x := srv.File(acme.admin, acme.id, []byte("Write-Output 'x'\n"))
	tools := srv.File(acme.admin, acme.id, []byte("a file named tools\n"))
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 1,
		[]verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"Office"}}},
		map[string]string{"groups/Office/x.ps1": x, "groups/Office/tools": tools}))
	a.Step(ctx)
	locked := errors.New("a run holds it")
	a.SwapLock = func() (func(), error) { return nil, locked }
	if _, err := a.Apply(ctx); !errors.Is(err, locked) {
		t.Fatalf("staged: %v", err)
	}
	a.SwapLock = nil
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 2,
		[]verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		map[string]string{"groups/office/x.ps1": x, "groups/office/tools/a.ps1": x}))
	a.Step(ctx)
	if ok, err := a.Apply(ctx); err != nil || !ok {
		t.Fatalf("applied over the stage left: %v %v", ok, err)
	}
	for _, p := range []string{"groups/office/x.ps1", "groups/office/tools/a.ps1"} {
		if b, err := os.ReadFile(filepath.Join(a.Managed, FilesFolder, filepath.FromSlash(p))); err != nil || string(b) != "Write-Output 'x'\n" {
			t.Errorf("%s: %q %v", p, b, err)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(a.Managed, FilesFolder, "groups"))
	if len(entries) != 1 || entries[0].Name() != "office" {
		t.Fatalf("the groups' folders: %v", entries)
	}
}

// A state with maintenance (v1.1): the agent says it takes it (its level, kept by the server), and the copy gives
// the payload the computer's window (its group's) and the restart's rule.
func TestCopyMaintenance(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	st := verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: srv.Now().Truncate(time.Second),
		Company: acme.chainID, Admins: int64(len(acme.lists)), Serial: 1, Server: srv.URL, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: map[string]string{}, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{},
		Maintenance: &verify.Maintenance{Restart: true, NoticeMinutes: 15, DeadlineDays: 3, InstallUpdates: true, UpdateDrivers: true,
			Windows: map[string]verify.Window{"office": {Days: []string{"Friday"}, Start: "22:00", End: "02:00"}}}}
	raw, err := verify.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := acme.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv.SubmitState(acme.admin, acme.id, signed)
	if _, err := a.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, err := a.Apply(ctx); err != nil || !ok {
		t.Fatalf("applied: %v %v", ok, err)
	}
	c, err := Verify(a.Dir, a.Managed)
	if err != nil {
		t.Fatal(err)
	}
	if m := c.Maintenance; m == nil || !m.Restart || m.NoticeMinutes != 15 || m.DeadlineDays != 3 || m.WindowOf != "office" ||
		!m.InstallUpdates || !m.UpdateDrivers ||
		m.Window.Start != "22:00" || m.Window.End != "02:00" || !slices.Equal(m.Window.Days, []string{"Friday"}) {
		t.Fatalf("the maintenance: %+v", c.Maintenance)
	}
}
