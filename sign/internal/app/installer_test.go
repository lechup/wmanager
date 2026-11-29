package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json/v2"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/certtag"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

func releaseCert(t *testing.T, cn string) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return key, cert
}

// An installer is genuine when the release's certificate signed it and its tag names this server, the company and
// a chain from its fingerprint; anything else is refused, said why.
func TestCheckInstaller(t *testing.T) {
	w, o3, o7 := withState(t)
	dir := t.TempDir()
	key, cert := releaseCert(t, "wmanager test release")
	cer := filepath.Join(dir, "release-certificate.cer")
	os.WriteFile(cer, cert.Raw, 0o600)
	plain, err := certtag.TestSigned(key, cert)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, b, 0o600)
		return p
	}
	tagged := func(name string, pe []byte, mod func(*agentproto.Tag)) string {
		tag := agentproto.Tag{Format: 1, Type: agentproto.TagType, Server: w.srv.URL, Token: "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
			Company: w.company, Name: "Acme", Lists: w.srv.Lists(w.company)}
		if mod != nil {
			mod(&tag)
		}
		raw, _ := json.Marshal(tag)
		out, err := certtag.Set(pe, raw)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, out)
	}
	good := tagged("good.exe", plain, nil)
	// The state names another certificate (the tests' "abab..."): refused, and a file given doesn't override it
	if _, err := w.anna.run("", "check-installer", "Acme", good); err == nil || !strings.Contains(err.Error(), "not by the release's certificate") {
		t.Fatalf("the state names another certificate: %v", err)
	}
	if _, err := w.anna.run("", "check-installer", "Acme", good, cer); err == nil ||
		!strings.Contains(err.Error(), "isn't the release's certificate the company's state names") {
		t.Fatalf("a certificate given against the state's: %v", err)
	}
	// The state names the release's certificate
	sum := sha256.Sum256(cert.Raw)
	d := draft([]verify.Computer{o3, o7}, map[string]string{}, "wifi")
	d["release"] = hex.EncodeToString(sum[:])
	w.srv.Draft(w.anna.account, w.company, "state", d)
	w.anna.must("1\nyes\n", "sign", "Acme")
	if out := w.anna.must("", "check-installer", "Acme", good); !strings.Contains(out, "The installer is genuine") ||
		!strings.Contains(out, "wmanager test release") || !strings.Contains(out, "the one state 2 (admin list 1) names") {
		t.Fatalf("a genuine installer: %s", out)
	}
	if out := w.anna.must("", "check-installer", "Acme", good, cer); !strings.Contains(out, "The installer is genuine") {
		t.Fatalf("the state's certificate given too: %s", out)
	}
	if out := w.anna.must("", "check-installer", "Acme", write("plain.exe", plain)); !strings.Contains(out, "with no tag") {
		t.Fatalf("the release's agent untagged: %s", out)
	}
	// A chain of its own, not the company's
	stranger, _ := softkey.New(verify.ES256)
	raw, _ := verify.Marshal(verify.Admins{Format: verify.Format, Type: verify.TypeAdmins, SignedAt: time.Now().UTC().Truncate(time.Second),
		Nonce: strings.Repeat("ef", 16), Sequence: 1, Administrators: []verify.Administrator{{Name: "Eve", Keys: []verify.Key{stranger.ListKey()}}}})
	forged, _ := stranger.SignStatement(raw, softkey.Options{})
	otherKey, otherCert := releaseCert(t, "someone else")
	otherPE, _ := certtag.TestSigned(otherKey, otherCert)
	changed := append([]byte{}, plain...)
	changed[200] ^= 1
	for name, c := range map[string]struct{ file, says string }{
		"signed by another":     {tagged("other.exe", otherPE, nil), "not by the release's certificate"},
		"changed after signing": {tagged("changed.exe", changed, nil), "isn't signed as a release is"},
		"for another server":    {tagged("server.exe", plain, func(t *agentproto.Tag) { t.Server = "https://wm.example.org" }), "it is for the server"},
		"for another company":   {tagged("company.exe", plain, func(t *agentproto.Tag) { t.Company = "11111111-1111-4111-8111-111111111111" }), "it is for the company"},
		"another chain":         {tagged("chain.exe", plain, func(t *agentproto.Tag) { t.Lists = []verify.Signed{forged} }), "doesn't check against the fingerprint"},
		"a tag that isn't one":  {tagged("tag.exe", plain, func(t *agentproto.Tag) { t.Type = "other" }), "isn't one of wmanager's"},
	} {
		out, err := w.anna.run("", "check-installer", "Acme", c.file)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	ocer := filepath.Join(dir, "other.cer")
	os.WriteFile(ocer, otherCert.Raw, 0o600)
	if _, err := w.anna.run("", "check-installer", "Acme", tagged("other2.exe", otherPE, nil), ocer); err == nil ||
		!strings.Contains(err.Error(), "isn't the release's certificate the company's state names") {
		t.Fatalf("another certificate given: %v", err)
	}
	// An older chain than the one held: list 2 added, the tag's stops at list 1
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	if _, err := w.anna.run("", "check-installer", "Acme", good); err == nil || !strings.Contains(err.Error(), "stops at list 1") {
		t.Fatalf("an older chain: %v", err)
	}
	if out := w.anna.must("", "check-installer", "Acme", tagged("new.exe", plain, nil)); !strings.Contains(out, "genuine") {
		t.Fatalf("the chain as it is now: %s", out)
	}
}
