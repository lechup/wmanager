package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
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

// release makes a release's files signed with the key, with wmanager-sign's program for this computer, and the next
// release certificate when one is given.
func (k releaseKey) release(program []byte, next []byte) map[string][]byte {
	files := map[string][]byte{"release-certificate.cer": k.cert, ownProgram(): program}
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

	tag, files = "v2.0.0", old.release([]byte("program 2.0.0"), nil)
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
	tag, files = "v2.0.1", old.release([]byte("program 2.0.1"), nil)
	files[ownProgram()] = []byte("something else")
	if _, err := p.run("", "update"); err == nil || !strings.Contains(err.Error(), "isn't as its signed SHA256SUMS names it") || program() != "program 2.0.0" {
		t.Fatalf("a changed program: %v", err)
	}
	// A new release key, named by a release signed with the old one
	tag, files = "v2.1.0", old.release([]byte("program 2.1.0"), rotated.cert)
	if out := p.must("", "update"); !strings.Contains(out, "names the next release certificate") || program() != "program 2.1.0" {
		t.Fatalf("the next certificate: %s", out)
	}
	tag, files = "v2.2.0", old.release([]byte("program 2.2.0"), nil) // the old key's: no more
	if _, err := p.run("", "update"); err == nil || !strings.Contains(err.Error(), "signed with another release certificate") {
		t.Fatalf("the old key's release after the next one: %v", err)
	}
	tag, files = "v2.3.0", rotated.release([]byte("program 2.3.0"), nil)
	if out := p.must("", "update"); !strings.Contains(out, "updated to release v2.3.0") || program() != "program 2.3.0" {
		t.Fatalf("the next key's release: %s", out)
	}
}
