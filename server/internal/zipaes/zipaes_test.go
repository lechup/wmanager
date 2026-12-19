package zipaes

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The archive is a ZIP Go's reader takes: one entry, AES's method and extra field, the name in UTF-8; its data opens
// with the password, not with another, nor changed.
func TestWrite(t *testing.T) {
	content := []byte("\xef\xbb\xbfcomputer,key\r\nOFFICE-01," + strings.Repeat("123456-", 7) + "123456\r\n")
	at := time.Date(2026, 12, 16, 10, 31, 7, 0, time.UTC)
	var b bytes.Buffer
	if err := Write(&b, "klucze-odzyskiwania.csv", content, "a password", at); err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.File) != 1 {
		t.Fatalf("%d entries", len(r.File))
	}
	f := r.File[0]
	if f.Name != "klucze-odzyskiwania.csv" || f.Method != methodAES || f.Flags&1 == 0 || f.Flags&0x800 == 0 ||
		f.UncompressedSize64 != uint64(len(content)) || f.CRC32 != 0 || !f.Modified.Equal(time.Date(2026, 12, 16, 10, 31, 6, 0, time.UTC)) ||
		hex.EncodeToString(f.Extra) != "0199070002004145030800" {
		t.Fatalf("the entry: %+v %x", f.FileHeader, f.Extra)
	}
	raw, err := f.OpenRaw()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(raw)
	if got, err := Open(body, "a password"); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("opened: %q %v", got, err)
	}
	if _, err := Open(body, "another"); err == nil {
		t.Fatal("opened with another password")
	}
	changed := bytes.Clone(body)
	changed[SaltSize+2] ^= 1
	if _, err := Open(changed, "a password"); err == nil {
		t.Fatal("opened changed")
	}
	// Each archive has its own salt
	var again bytes.Buffer
	Write(&again, "klucze-odzyskiwania.csv", content, "a password", at)
	if bytes.Equal(again.Bytes(), b.Bytes()) {
		t.Fatal("the same archive twice")
	}
	for _, bad := range []struct{ name, password string }{{"", "p"}, {strings.Repeat("a", 256), "p"}, {"\xff", "p"}, {"a.csv", ""}} {
		if err := Write(io.Discard, bad.name, content, bad.password, at); err == nil {
			t.Fatalf("written: %q %q", bad.name, bad.password)
		}
	}
}

// Several files: each entry at its offset, opening with the password, each with a salt of its own; a name twice, or
// none, refused.
func TestWriteFiles(t *testing.T) {
	files := []File{{"recovery-keys.csv", []byte("computer,key\r\n")}, {"bios-passwords.csv", []byte("serial,password\r\nSN-1,bcdefghjknpr\r\n")}}
	var b bytes.Buffer
	if err := WriteFiles(&b, files, "a password", time.Now()); err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.File) != len(files) {
		t.Fatalf("%d entries", len(r.File))
	}
	salts := map[string]bool{}
	for i, f := range r.File {
		raw, err := f.OpenRaw()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(raw)
		if got, err := Open(body, "a password"); f.Name != files[i].Name || err != nil || !bytes.Equal(got, files[i].Data) {
			t.Fatalf("%d: %s %q %v", i, f.Name, got, err)
		}
		salts[string(body[:SaltSize])] = true
	}
	if len(salts) != len(files) {
		t.Fatal("a salt twice")
	}
	for _, bad := range [][]File{nil, {{"a.csv", nil}, {"a.csv", nil}}} {
		if err := WriteFiles(io.Discard, bad, "p", time.Now()); err == nil {
			t.Fatalf("written: %v", bad)
		}
	}
}

// WinZip's counter mode: the counter a 128-bit little-endian number from 1, carried over its bytes (AES's
// keystream checked against the cipher run block by block).
func TestCounter(t *testing.T) {
	key := bytes.Repeat([]byte{7}, keySize)
	zero := make([]byte, 16*3+5)
	stream, err := crypt(key, zero)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"01", "02", "03", "04"} {
		block := make([]byte, 16)
		b, _ := hex.DecodeString(want)
		copy(block, b)
		got, _ := ecb(key, block)
		n := min(16, len(stream)-16*i)
		if !bytes.Equal(stream[16*i:16*i+n], got[:n]) {
			t.Fatalf("block %d", i)
		}
	}
}

// 7-Zip opens it, both files, with the password: another archiver's word. Skipped without 7-Zip, but on CI, which installs it.
func TestSevenZip(t *testing.T) {
	var bin string
	for _, name := range []string{"7z", "7zz", "7za"} {
		if p, err := exec.LookPath(name); err == nil {
			bin = p
			break
		}
	}
	if bin == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("no 7-Zip on CI")
		}
		t.Skip("no 7-Zip")
	}
	// Random bytes: they don't deflate, so the counter runs past 256 blocks and carries
	content := make([]byte, 64<<10)
	rand.Read(content)
	dir := t.TempDir()
	p := filepath.Join(dir, "keys.zip")
	var b bytes.Buffer
	if err := WriteFiles(&b, []File{{"recovery-keys.csv", content}, {"bios-passwords.csv", content[:1000]}}, "Correct-Horse-7", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "x", "-y", "-o"+dir, "-pCorrect-Horse-7", p).CombinedOutput()
	if err != nil {
		t.Fatalf("7z: %v %s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "recovery-keys.csv"))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("7z's file: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "bios-passwords.csv")); err != nil || !bytes.Equal(got, content[:1000]) {
		t.Fatalf("7z's second file: %v", err)
	}
	if out, err := exec.Command(bin, "t", "-pwrong", p).CombinedOutput(); err == nil {
		t.Fatalf("7z took a wrong password: %s", out)
	}
}

// ecb is AES on one block.
func ecb(key, block []byte) ([]byte, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	c.Encrypt(out, block)
	return out, nil
}
