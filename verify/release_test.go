package verify_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
)

func releaseCert(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wmanager release"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// A release's SHA256SUMS signed with the release certificate's key (ECDSA or RSA, as openssl dgst -sha256 -sign
// makes it): its files read; another key's, a changed byte, a sum file not as sha256sum writes it refused.
func TestVerifyRelease(t *testing.T) {
	sums := []byte(strings.Repeat("a", 64) + "  wmanager-v1.0.0.zip\n" + strings.Repeat("b", 64) + " *wmanager-agent.exe\n")
	digest := sha256.Sum256(sums)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecSig, _ := ecdsa.SignASN1(rand.Reader, ec, digest[:])
	rsaSig, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, digest[:])
	ecCert, rsaCert := releaseCert(t, ec), releaseCert(t, rk)
	for name, c := range map[string]struct{ sig, cert []byte }{"ECDSA": {ecSig, ecCert}, "RSA": {rsaSig, rsaCert}} {
		files, err := verify.VerifyRelease(sums, c.sig, c.cert)
		if err != nil || files["wmanager-agent.exe"] != strings.Repeat("b", 64) || len(files) != 2 {
			t.Fatalf("%s: %v %v", name, files, err)
		}
	}
	if verify.CertHash(ecCert) == verify.CertHash(rsaCert) || len(verify.CertHash(ecCert)) != 64 {
		t.Fatal("the certificates' hashes")
	}
	changed := append([]byte{}, sums...)
	changed[0] = 'c'
	for name, c := range map[string]struct{ sums, sig, cert []byte }{
		"another key's":  {sums, ecSig, rsaCert},
		"a changed byte": {changed, ecSig, ecCert},
		"no signature":   {sums, nil, ecCert},
		"no certificate": {sums, ecSig, []byte("x")},
		"a folder":       {[]byte(strings.Repeat("a", 64) + "  lib/x.ps1\n"), nil, ecCert},
		"a name twice":   {[]byte(strings.Repeat("a", 64) + "  x\n" + strings.Repeat("a", 64) + "  x\n"), nil, ecCert},
		"uppercase hex":  {[]byte(strings.Repeat("A", 64) + "  x\n"), nil, ecCert},
		"nothing at all": {nil, ecSig, ecCert},
	} {
		s := c.sig
		if s == nil && c.sums != nil && name != "no signature" { // signed rightly: the sums themselves refused
			d := sha256.Sum256(c.sums)
			s, _ = ecdsa.SignASN1(rand.Reader, ec, d[:])
		}
		if _, err := verify.VerifyRelease(c.sums, s, c.cert); !errors.Is(err, verify.ErrRelease) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
