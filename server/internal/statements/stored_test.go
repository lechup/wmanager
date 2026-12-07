package statements

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/internal/store/storetest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

func TestStoredFiles(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	dir := t.TempDir()
	driver := bytes.Repeat([]byte{0x4d, 0x5a, 0, 1}, 1<<16)
	h := sha256.Sum256(driver)
	if _, err := StoreFile(ctx, e.s, "", e.admin, e.company, h, -1, bytes.NewReader(driver)); !errors.Is(err, ErrNoStore) {
		t.Fatalf("without a folder: %v", err)
	}
	for name, c := range map[string]struct {
		account string
		hash    [32]byte
		want    error
	}{
		"a person":          {e.person, h, ErrNotAdmin},
		"another's company": {e.outside, h, ErrNotMember},
		"another hash":      {e.admin, [32]byte{1}, ErrFileHash},
	} {
		if _, err := StoreFile(ctx, e.s, dir, c.account, e.company, c.hash, -1, bytes.NewReader(driver)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if n, err := StoreFile(ctx, e.s, dir, e.admin, e.company, h, -1, bytes.NewReader(driver)); err != nil || n != int64(len(driver)) {
		t.Fatalf("StoreFile: %d %v", n, err)
	}
	// Again: kept once.
	if _, err := StoreFile(ctx, e.s, dir, e.admin, e.company, h, -1, bytes.NewReader(driver)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(storedPath(dir, e.company, h))
	if err != nil || !bytes.Equal(got, driver) {
		t.Fatalf("the file on disk: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".uploads", "*")); len(left) != 0 {
		t.Fatalf("uploads left behind: %v", left)
	}
	fi, _ := os.Stat(filepath.Join(dir, e.company))
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the company's folder is %v", fi.Mode().Perm())
	}
	// One upload a company at a time: a second waits for the first.
	pr, pw := io.Pipe()
	done := make(chan error)
	slow := []byte("slow")
	go func() {
		_, err := StoreFile(ctx, e.s, dir, e.admin, e.company, sha256.Sum256(slow), -1, pr)
		done <- err
	}()
	pw.Write(slow[:1])
	for range 500 {
		uploading.Lock()
		busy := uploading.company[e.company]
		uploading.Unlock()
		if busy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := StoreFile(ctx, e.s, dir, e.admin, e.company, h, -1, bytes.NewReader(driver)); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second upload of the company at once: %v", err)
	}
	pw.Write(slow[1:])
	pw.Close()
	if err := <-done; err != nil && !errors.Is(err, ErrQuota) {
		t.Fatalf("the first upload: %v", err)
	}
	// Over the limits, refused before anything is read.
	if _, err := StoreFile(ctx, e.s, dir, e.admin, e.company, h, MaxStored+1, bytes.NewReader(driver)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a file announced too large: %v", err)
	}
	db := storetest.Superuser(t, e.s)
	if _, err := db.Exec(ctx, `INSERT INTO stored_files (company_id, hash, size) VALUES ($1, $2, $3)`,
		e.company, bytes.Repeat([]byte{7}, 32), int64(MaxStoredCompany-1000)); err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{9}, 2000)
	if _, err := StoreFile(ctx, e.s, dir, e.admin, e.company, sha256.Sum256(other), -1, bytes.NewReader(other)); !errors.Is(err, ErrQuota) {
		t.Fatalf("over the company's quota: %v", err)
	}
	// An upload cut short leaves nothing after the next start.
	os.WriteFile(filepath.Join(dir, ".uploads", "upload-1"), []byte("half"), 0o600)
	if err := CleanUploads(dir); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".uploads", "*")); len(left) != 0 {
		t.Fatalf("left after a start: %v", left)
	}
	// A state may name it.
	st := e.state(e.key, 1, server, map[string][]byte{"drivers/x.cab": driver}, nil)
	if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, st, "", nil); err != nil {
		t.Fatalf("a state naming a stored file: %v", err)
	}
}

// A computer gets only its groups' files of the newest state, from the database or the disk.
func TestComputerFile(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	dir := t.TempDir()
	office, other := strings.Repeat("cd", 32), strings.Repeat("ef", 32)
	content := map[string][]byte{"choco-reqs.txt": []byte("vlc\n"), "groups/office/x.ps1": []byte("Write-Output x\n"),
		"groups/finance/y.ps1": []byte("Write-Output y\n")}
	for _, c := range content {
		if _, err := PutFile(ctx, e.s, e.admin, e.company, c); err != nil {
			t.Fatal(err)
		}
	}
	// One added with add-file, on the disk
	big := bytes.Repeat([]byte("z"), 1000)
	bh := sha256.Sum256(big)
	if _, err := StoreFile(ctx, e.s, dir, e.admin, e.company, bh, int64(len(big)), bytes.NewReader(big)); err != nil {
		t.Fatal(err)
	}
	hashes := map[string]string{"groups/office/setup.exe": hex.EncodeToString(bh[:])}
	for p, c := range content {
		h := sha256.Sum256(c)
		hashes[p] = hex.EncodeToString(h[:])
	}
	get := func(computer string, c []byte, hexHash string) (string, error) {
		t.Helper()
		var h [32]byte
		if c != nil {
			h = sha256.Sum256(c)
		} else {
			b, _ := hex.DecodeString(hexHash)
			h = [32]byte(b)
		}
		f, size, err := ComputerFile(ctx, e.s, dir, e.company, computer, false, h)
		if err != nil {
			return "", err
		}
		defer f.Close()
		b, _ := io.ReadAll(f)
		if int64(len(b)) != size {
			t.Fatalf("%d bytes, said %d", len(b), size)
		}
		return string(b), nil
	}
	if _, err := get(office, content["choco-reqs.txt"], ""); !errors.Is(err, ErrNoFile) {
		t.Fatalf("before any state: %v", err)
	}
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: time.Now().UTC().Truncate(time.Second),
		Company: e.chain.CompanyID(), Admins: 1, Serial: 1, Server: server, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: office, Name: "OFFICE-03", Groups: []string{"office"}}},
		Files: hashes, Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{}})
	signed, err := e.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	draft, _ := SaveDraft(ctx, e.s, e.admin, e.company, verify.TypeState, []byte(`{}`))
	if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, signed, draft, nil); err != nil {
		t.Fatal(err)
	}
	// Its groups' files and the common list, from the database and the disk
	for p, want := range map[string]string{"choco-reqs.txt": "vlc\n", "groups/office/x.ps1": "Write-Output x\n"} {
		if got, err := get(office, content[p], ""); err != nil || got != want {
			t.Errorf("%s: %q %v", p, got, err)
		}
	}
	if got, err := get(office, nil, hashes["groups/office/setup.exe"]); err != nil || got != string(big) {
		t.Errorf("a file on the disk: %d bytes, %v", len(got), err)
	}
	// Not another group's; not to a computer the state doesn't list (default_new is empty); not of another company
	if _, err := get(office, content["groups/finance/y.ps1"], ""); !errors.Is(err, ErrNoFile) {
		t.Errorf("another group's file: %v", err)
	}
	if _, err := get(other, content["choco-reqs.txt"], ""); !errors.Is(err, ErrNoFile) {
		t.Errorf("a computer not listed: %v", err)
	}
	if _, _, err := ComputerFile(ctx, e.s, dir, e.other, office, false, sha256.Sum256(content["choco-reqs.txt"])); !errors.Is(err, ErrNoFile) {
		t.Errorf("another company's: %v", err)
	}
	// Without the folder, a file on the disk can't be sent
	if _, _, err := ComputerFile(ctx, e.s, "", e.company, office, false, bh); !errors.Is(err, ErrNoStore) {
		t.Errorf("no folder: %v", err)
	}
}
