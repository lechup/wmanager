package certtag

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"
)

func signedPE(t *testing.T, key *ecdsa.PrivateKey, cert *x509.Certificate) []byte {
	t.Helper()
	pe, err := TestSigned(key, cert)
	if err != nil {
		t.Fatal(err)
	}
	return pe
}

func signer(t *testing.T, cn string) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return key, cert
}

func TestSigner(t *testing.T) {
	key, cert := signer(t, "wmanager test release")
	pe := signedPE(t, key, cert)
	got, err := Signer(pe)
	if err != nil || !got.Equal(cert) {
		t.Fatalf("a good signature: %v", err)
	}
	// Tagged, and tagged again: the same signer
	tagged, err := Set(pe, []byte(`{"server":"https://wm.example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Signer(tagged); err != nil || !got.Equal(cert) {
		t.Fatalf("a tagged file: %v", err)
	}
	// The checksum isn't signed
	f, _ := parse(pe)
	sum := append([]byte{}, pe...)
	sum[f.checksumOffset] ^= 0xff
	if _, err := Signer(sum); err != nil {
		t.Fatalf("a checksum changed: %v", err)
	}
	// A byte of the file changed: refused
	for _, at := range []int{2, f.checksumOffset - 1, f.checksumOffset + 4, f.attrCertOffset - 1} {
		changed := append([]byte{}, pe...)
		changed[at] ^= 0x01
		if _, err := Signer(changed); err == nil {
			t.Errorf("byte %d changed: taken", at)
		}
	}
	// Signed by another key than its certificate's
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := Signer(signedPE(t, other, cert)); !errors.Is(err, ErrSignature) {
		t.Fatalf("another key: %v", err)
	}
	// Not signed at all (the shape of a signature, no signer)
	plain, _ := TestPE([][]byte{cert.Raw}, nil)
	if _, err := Signer(plain); !errors.Is(err, ErrSignature) {
		t.Fatalf("no signer: %v", err)
	}
	// ImageHash doesn't change with the tag
	h1, _ := ImageHash(pe)
	h2, _ := ImageHash(tagged)
	if h1 != h2 {
		t.Fatal("the tag changed the image's hash")
	}
}

func TestUntagAndUsage(t *testing.T) {
	key, cert := signer(t, "wmanager test release")
	pe := signedPE(t, key, cert)
	tagged, _ := Set(pe, []byte(`{"token":"secret"}`))
	plain, err := Untag(tagged)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := Get(plain); ok || err != nil {
		t.Fatalf("untagged still has a tag: %v %v", ok, err)
	}
	if got, err := Signer(plain); err != nil || !got.Equal(cert) {
		t.Fatalf("untagged, its signature: %v", err)
	}
	if again, _ := Untag(plain); len(again) != len(plain) {
		t.Fatal("untagging an untagged file changed it")
	}
	// Untagged, a tagged file is the file before its tag, byte for byte, whatever the tag's length
	for n := 0; n < 40; n++ {
		withTag, err := Set(pe, bytes.Repeat([]byte("x"), n+1))
		if err != nil {
			t.Fatal(err)
		}
		back, err := Untag(withTag)
		if err != nil || !bytes.Equal(back, pe) {
			t.Fatalf("a tag of %d bytes, taken off: %d bytes, not %d (%v)", n+1, len(back), len(pe), err)
		}
	}
	if err := Taggable(pe); err != nil {
		t.Fatalf("a signed file: %v", err)
	}
	if err := Taggable([]byte("MZ")); err == nil {
		t.Fatal("not a PE file, taggable")
	}
	// A certificate not for signing code
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "a server"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k2.PublicKey, k2)
	c2, _ := x509.ParseCertificate(der)
	if _, err := Signer(signedPE(t, k2, c2)); !errors.Is(err, ErrSignature) {
		t.Fatalf("a certificate not for signing code: %v", err)
	}
	// No signature at all
	if _, _, err := Get([]byte("MZ")); err == nil {
		t.Fatal("not a PE file")
	}
}
