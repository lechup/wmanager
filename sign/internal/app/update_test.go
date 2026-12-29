package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type releaseKey struct {
	key  *ecdsa.PrivateKey
	cert []byte
}

func newReleaseKey(t *testing.T) releaseKey {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wmanager release"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return releaseKey{k, cert}
}

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// release makes a release's files signed with the key: its payload's ZIP, named by the tag, wmanager-sign's program
// for this computer, and the next release certificate when one is given.
func (k releaseKey) release(tag string, program []byte, next []byte) map[string][]byte {
	files := map[string][]byte{"release-certificate.cer": k.cert, ownProgram(): program, "wmanager-" + tag + ".zip": []byte("the payload " + tag)}
	if next != nil {
		files[NextCert] = next
	}
	var sums strings.Builder
	for name, b := range files {
		fmt.Fprintf(&sums, "%s  %s\n", sha(b), name)
	}
	files["SHA256SUMS"] = []byte(sums.String())
	d := sha256.Sum256(files["SHA256SUMS"])
	files["SHA256SUMS.sig"], _ = ecdsa.SignASN1(rand.Reader, k.key, d[:])
	return files
}

// wmanager-sign's own update (stage 6d): refused without a release certificate to trust; the newest release's
// program taken when its SHA256SUMS is signed with the one trusted, not again when it is this one; a next release
// certificate a release names trusted from then on, the old one's releases no more; a program not as its SHA256SUMS
// names it refused.
func TestUpdate(t *testing.T) {
	if ownProgram() == "" {
		t.Skip("no wmanager-sign for this computer in a release")
	}
	w := setup(t)
	p := w.anna
	old, rotated := newReleaseKey(t), newReleaseKey(t)
	var tag string
	var files map[string][]byte
	ts := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest" {
			fmt.Fprintf(rw, `{"tag_name": %q, "draft": false}`, tag)
			return
		}
		if b, ok := files[strings.TrimPrefix(r.URL.Path, "/releases/"+tag+"/")]; ok {
			rw.Write(b)
			return
		}
		http.NotFound(rw, r)
	}))
	defer ts.Close()
	p.releases, p.releasesHTTP, p.releasesAPI = ts.URL+"/releases", ts.Client(), ts.URL+"/latest"
	p.exe = filepath.Join(t.TempDir(), ownProgram())
	os.WriteFile(p.exe, []byte("the program before"), 0o755)
	program := func() string { b, _ := os.ReadFile(p.exe); return string(b) }

	tag, files = "v2.0.0", old.release("v2.0.0", []byte("program 2.0.0"), nil)
	if _, err := p.run("", "update"); err == nil || !strings.Contains(err.Error(), "knows no release certificate") {
		t.Fatalf("without a certificate to trust: %v", err)
	}
	p.trustedRelease = sha(old.cert)
	if out := p.must("", "update"); !strings.Contains(out, "updated to release v2.0.0") || program() != "program 2.0.0" {
		t.Fatalf("the update: %q %s", program(), out)
	}
	if out := p.must("", "update"); !strings.Contains(out, "the newest release's already") {
		t.Fatalf("again: %s", out)
	}
	// A program not as its SHA256SUMS names it
	tag, files = "v2.0.1", old.release("v2.0.1", []byte("program 2.0.1"), nil)
	files[ownProgram()] = []byte("something else")
	if _, err := p.run("", "update"); err == nil || !strings.Contains(err.Error(), "isn't as its signed SHA256SUMS names it") || program() != "program 2.0.0" {
		t.Fatalf("a changed program: %v", err)
	}
	// A new release key, named by a release signed with the old one
	tag, files = "v2.1.0", old.release("v2.1.0", []byte("program 2.1.0"), rotated.cert)
	if out := p.must("", "update"); !strings.Contains(out, "names the next release certificate") || program() != "program 2.1.0" {
		t.Fatalf("the next certificate: %s", out)
	}
	tag, files = "v2.2.0", old.release("v2.2.0", []byte("program 2.2.0"), nil) // the old key's: no more
	if _, err := p.run("", "update"); err == nil || !strings.Contains(err.Error(), "signed with another release certificate") {
		t.Fatalf("the old key's release after the next one: %v", err)
	}
	tag, files = "v2.3.0", rotated.release("v2.3.0", []byte("program 2.3.0"), nil)
	if out := p.must("", "update"); !strings.Contains(out, "updated to release v2.3.0") || program() != "program 2.3.0" {
		t.Fatalf("the next key's release: %s", out)
	}
}

// releaseServer is a test server standing for GitHub: the newest release's tag, and the files under each tag (one
// that is nil fails, 500).
func releaseServer(t *testing.T, p *person, latest *string, files map[string]map[string][]byte) {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest" {
			fmt.Fprintf(rw, `{"tag_name": %q, "draft": false}`, *latest)
			return
		}
		tag, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/releases/"), "/")
		if b, ok := files[tag][name]; ok && b == nil {
			http.Error(rw, "unavailable", http.StatusInternalServerError)
			return
		} else if ok {
			rw.Write(b)
			return
		}
		http.NotFound(rw, r)
	}))
	t.Cleanup(ts.Close)
	p.releases, p.releasesHTTP, p.releasesAPI = ts.URL+"/releases", ts.Client(), ts.URL+"/latest"
}

// update doesn't go back: an older release's signed files under a newer tag aren't taken for it, and a release older
// than the newest installed here (kept in the folder, or the program's own tag) only with -older.
func TestUpdateNotBack(t *testing.T) {
	if ownProgram() == "" {
		t.Skip("no wmanager-sign for this computer in a release")
	}
	w := setup(t)
	p := w.anna
	k := newReleaseKey(t)
	p.trustedRelease = sha(k.cert)
	latest := "v2.0.0"
	files := map[string]map[string][]byte{}
	for _, tag := range []string{"v2.0.0", "v2.3.1", "v2.4.0-rc.1", "v2.4.0"} {
		files[tag] = k.release(tag, []byte("program "+tag), nil)
	}
	releaseServer(t, p, &latest, files)
	p.exe = filepath.Join(t.TempDir(), ownProgram())
	os.WriteFile(p.exe, []byte("the program before"), 0o755)
	program := func() string { b, _ := os.ReadFile(p.exe); return string(b) }

	// v2.0.0's signed files served as v2.3.1's: not taken
	honest := files["v2.3.1"]
	files["v2.3.1"], latest = files["v2.0.0"], "v2.3.1"
	if _, err := p.run("", "update"); err == nil || !strings.Contains(err.Error(), "its SHA256SUMS is not that of release v2.3.1") ||
		program() != "the program before" {
		t.Fatalf("another release's files under the tag: %v, %q", err, program())
	}
	files["v2.3.1"] = honest

	// v2.3.1 installed, then GitHub names v2.0.0 (correctly signed): refused, the program kept
	if out := p.must("", "update"); !strings.Contains(out, "updated to release v2.3.1") || program() != "program v2.3.1" {
		t.Fatalf("v2.3.1: %q %s", program(), out)
	}
	if tag, _ := p.home.InstalledRelease(); tag != "v2.3.1" {
		t.Fatalf("installed: %q", tag)
	}
	latest = "v2.0.0"
	if _, err := p.run("", "update"); err == nil || !strings.Contains(err.Error(), "v2.0.0, is older than v2.3.1") || program() != "program v2.3.1" {
		t.Fatalf("an older release: %v, %q", err, program())
	}
	// Taken on purpose with -older; the newest installed stays v2.3.1, and the older one is current from then on
	if out := p.must("", "update", "-older"); !strings.Contains(out, "updated to release v2.0.0") || program() != "program v2.0.0" {
		t.Fatalf("-older: %q %s", program(), out)
	}
	if tag, _ := p.home.InstalledRelease(); tag != "v2.3.1" {
		t.Fatalf("installed after -older: %q", tag)
	}
	if out := p.must("", "update"); !strings.Contains(out, "the newest release's already (v2.0.0)") {
		t.Fatalf("current after -older: %s", out)
	}
	// A release candidate of the next version, then the version: both newer, both taken
	for _, tag := range []string{"v2.4.0-rc.1", "v2.4.0"} {
		latest = tag
		if out := p.must("", "update"); !strings.Contains(out, "updated to release "+tag) || program() != "program "+tag {
			t.Fatalf("%s: %q %s", tag, program(), out)
		}
		if got, _ := p.home.InstalledRelease(); got != tag {
			t.Fatalf("installed: %q, want %s", got, tag)
		}
	}
	latest = "v2.4.0-rc.1"
	if _, err := p.run("", "update"); err == nil || !strings.Contains(err.Error(), "is older than v2.4.0") {
		t.Fatalf("the candidate after the version: %v", err)
	}

	// The program's own tag, compiled in, bounds it too with nothing kept in the folder
	os.Remove(filepath.Join(p.home.Dir, "release-installed"))
	os.WriteFile(p.exe, []byte("a v2.3.1 downloaded by hand"), 0o755)
	Version = "v2.3.1"
	t.Cleanup(func() { Version = "" })
	latest = "v2.0.0"
	if _, err := p.run("", "update"); err == nil || !strings.Contains(err.Error(), "is older than v2.3.1") {
		t.Fatalf("older than the program's own tag: %v", err)
	}
}

// A next release certificate is trusted only once the release naming it is installed (or is this program): an update
// that fails on the way leaves the old one trusted, so the same release is taken on the next try. A trust file not as
// written (64 characters that aren't hex) is ignored.
func TestUpdateNextCertOnceInstalled(t *testing.T) {
	if ownProgram() == "" {
		t.Skip("no wmanager-sign for this computer in a release")
	}
	w := setup(t)
	p := w.anna
	old, rotated := newReleaseKey(t), newReleaseKey(t)
	p.trustedRelease = sha(old.cert)
	latest := "v2.1.0"
	files := map[string]map[string][]byte{"v2.1.0": old.release("v2.1.0", []byte("program v2.1.0"), rotated.cert)}
	releaseServer(t, p, &latest, files)
	p.exe = filepath.Join(t.TempDir(), ownProgram())
	os.WriteFile(p.exe, []byte("the program before"), 0o755)
	program := func() string { b, _ := os.ReadFile(p.exe); return string(b) }
	trust := filepath.Join(p.home.Dir, "release-certificate")

	good := files["v2.1.0"][ownProgram()]
	files["v2.1.0"][ownProgram()] = nil // its download fails
	if out, err := p.run("", "update"); err == nil || !strings.Contains(err.Error(), "isn't updated") ||
		strings.Contains(out, "names the next release certificate") || program() != "the program before" {
		t.Fatalf("a failed download: %v\n%s", err, out)
	}
	if _, err := os.Stat(trust); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the next certificate trusted before its release was installed: %v", err)
	}
	files["v2.1.0"][ownProgram()] = good
	if out := p.must("", "update"); !strings.Contains(out, "updated to release v2.1.0") ||
		!strings.Contains(out, "names the next release certificate") || program() != "program v2.1.0" {
		t.Fatalf("the next try: %q\n%s", program(), out)
	}
	if h, err := p.home.TrustedRelease(); err != nil || h != sha(rotated.cert) {
		t.Fatalf("trusted after the install: %q %v", h, err)
	}

	// Not hex: ignored, the compiled-in certificate trusted again; the program already at the release naming the next
	// one switches too
	os.WriteFile(trust, []byte(strings.Repeat("z", 64)+"\n"), 0o600)
	if h, err := p.home.TrustedRelease(); err != nil || h != "" {
		t.Fatalf("a trust file not hex: %q %v", h, err)
	}
	if out := p.must("", "update"); !strings.Contains(out, "the newest release's already (v2.1.0)") ||
		!strings.Contains(out, "names the next release certificate") {
		t.Fatalf("current, naming the next: %s", out)
	}
	if h, _ := p.home.TrustedRelease(); h != sha(rotated.cert) {
		t.Fatalf("trusted after current: %q", h)
	}
	if p.home.SetTrustedRelease(strings.Repeat("Z", 64)) == nil {
		t.Fatal("a hash not in lower-case hex kept")
	}
}

func TestCompareTags(t *testing.T) {
	ordered := []string{"", "v0.9.0", "v1.0.0-1", "v1.0.0-2", "v1.0.0-10", "v1.0.0-alpha", "v1.0.0-alpha.1", "v1.0.0-alpha.beta",
		"v1.0.0-beta", "v1.0.0-beta.2", "v1.0.0-beta.11", "v1.0.0-rc.1", "v1.0.0", "v1.0.1", "v1.2.0", "v1.10.0", "v2.0.0", "v10.0.0"}
	for i, a := range ordered {
		for j, b := range ordered {
			if got := compareTags(a, b); (got < 0) != (i < j) || (got == 0) != (i == j) {
				t.Errorf("compareTags(%q, %q) = %d", a, b, got)
			}
		}
	}
	if compareTags("v01.0.0", "v1.0.0") != 0 || compareTags("v1.0.0", "v99999999999999999999.0.0") >= 0 {
		t.Error("numbers not compared as numbers")
	}
}
