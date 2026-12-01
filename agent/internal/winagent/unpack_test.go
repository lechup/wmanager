package winagent

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func zipOf(t *testing.T, files map[string]string) string {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, content := range files {
		f, _ := w.Create(name)
		f.Write([]byte(content))
	}
	w.Close()
	p := filepath.Join(t.TempDir(), "r.zip")
	os.WriteFile(p, b.Bytes(), 0o600)
	return p
}

// A release's ZIP unpacked into its folder, made anew; a name outside it refused.
func TestUnpack(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "unpacked")
	os.MkdirAll(dest, 0o700)
	os.WriteFile(filepath.Join(dest, "left.txt"), []byte("from before"), 0o600)
	if err := Unpack(zipOf(t, map[string]string{"wmanager/Provision.ps1": "x", "wmanager/lib/Common.ps1": "y"}), dest); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "wmanager", "lib", "Common.ps1")); err != nil || string(b) != "y" {
		t.Fatalf("unpacked: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "left.txt")); err == nil {
		t.Fatal("what was there before stays")
	}
	for _, bad := range []string{"../evil.ps1", "/abs.ps1", "wmanager/../../x"} {
		if err := Unpack(zipOf(t, map[string]string{bad: "x"}), dest); err == nil || !strings.Contains(err.Error(), "outside its folder") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
