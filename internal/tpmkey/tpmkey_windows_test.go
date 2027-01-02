package tpmkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

// The software provider works on any Windows (CI's runner too); the TPM only where there is one. Machine keys
// need an administrator, as CI's runner is.
func TestKeyLifecycle(t *testing.T) {
	for _, provider := range []string{SoftwareProvider, PlatformProvider} {
		t.Run(provider, func(t *testing.T) {
			name := "wmanager-test-" + t.Name()[len(t.Name())-8:]
			k, err := Replace(provider, name)
			if err != nil {
				if provider == PlatformProvider {
					t.Skipf("no TPM here: %v", err)
				}
				t.Fatal(err)
			}
			if _, err := Create(provider, name); !errors.Is(err, ErrExists) {
				t.Fatalf("Create over an existing key: %v", err)
			}
			digest := sha256.Sum256([]byte("wmanager test"))
			sig, err := k.SignDigest(digest[:])
			if err != nil {
				t.Fatal(err)
			}
			if !ecdsa.VerifyASN1(k.Public(), digest[:], sig) {
				t.Fatal("the signature doesn't verify")
			}
			pub := k.Public()
			k.Close()
			again, err := Open(provider, name)
			if err != nil {
				t.Fatal(err)
			}
			if !again.Public().Equal(pub) {
				t.Fatal("another key after opening again")
			}
			if err := again.Delete(); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(provider, name); !errors.Is(err, ErrNotFound) {
				t.Fatalf("after Delete: %v", err)
			}
			if _, err := again.SignDigest(digest[:8]); err == nil {
				t.Fatal("a short digest signed")
			}
		})
	}
}

// A sealing key (RSA-2048, decryption alone): made with the security given, its public key read, what is encrypted to
// it by crypto/rsa (OAEP, SHA-256) decrypted, the same key opened again, then deleted; in the software provider on
// any Windows, in the TPM where there is one.
func TestRSAKeyLifecycle(t *testing.T) {
	for _, provider := range []string{SoftwareProvider, PlatformProvider} {
		t.Run(provider, func(t *testing.T) {
			name := "wmanager-test-rsa-" + t.Name()[len(t.Name())-8:]
			DeleteNamed(provider, name)
			k, err := CreateRSA(provider, name, "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)") // an administrator can't give SYSTEM the key
			if errors.Is(err, ErrNoProvider) && provider == PlatformProvider {
				t.Skipf("no TPM here: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer DeleteNamed(provider, name)
			if _, err := CreateRSA(provider, name, ""); !errors.Is(err, ErrExists) {
				t.Fatalf("CreateRSA over an existing key: %v", err)
			}
			if k.Public().N.BitLen() != RSABits || k.Public().E != 65537 {
				t.Fatalf("the public key: %d bits, e %d", k.Public().N.BitLen(), k.Public().E)
			}
			if only, err := k.DecryptOnly(); err != nil || !only {
				t.Fatalf("its usage: %v %v", only, err)
			}
			if exp, err := k.Exportable(); err != nil || exp {
				t.Fatalf("exportable: %v %v", exp, err)
			}
			sd, err := k.Security()
			if err != nil {
				t.Fatal(err)
			}
			if owner, _, err := sd.Owner(); err != nil || owner.String() != "S-1-5-32-544" || !strings.Contains(sd.String(), ";;;SY)") {
				t.Fatalf("its security: %v %v", sd, err)
			}
			secret := []byte("a secret of twenty b")
			ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, k.Public(), secret, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := k.Decrypt(ct); err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("decrypted: %q %v", got, err)
			}
			if _, err := k.Decrypt(ct[:100]); err == nil {
				t.Fatal("a short ciphertext decrypted")
			}
			bad := bytes.Clone(ct)
			bad[10] ^= 1
			if _, err := k.Decrypt(bad); err == nil {
				t.Fatal("a changed ciphertext decrypted")
			}
			labelled, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, k.Public(), secret, []byte("label"))
			if _, err := k.Decrypt(labelled); err == nil {
				t.Fatal("one with a label decrypted")
			}
			pub := k.Public()
			k.Close()
			again, err := OpenRSA(provider, name)
			if err != nil || !again.Public().Equal(pub) {
				t.Fatalf("opened again: %v", err)
			}
			if got, err := again.Decrypt(ct); err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("decrypted after opening again: %v", err)
			}
			if err := again.Delete(); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenRSA(provider, name); !errors.Is(err, ErrNotFound) {
				t.Fatalf("after Delete: %v", err)
			}
			// The computer's ECDSA key isn't taken for one: of another kind, deleted by its name alone
			ec, err := Replace(provider, name)
			if err != nil {
				t.Fatal(err)
			}
			ec.Close()
			if _, err := OpenRSA(provider, name); !errors.Is(err, ErrWrongKind) {
				t.Fatalf("an ECDSA key opened as a sealing key: %v", err)
			}
			if err := DeleteNamed(provider, name); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(provider, name); !errors.Is(err, ErrNotFound) {
				t.Fatalf("after DeleteNamed: %v", err)
			}
			if err := DeleteNamed(provider, name); !errors.Is(err, ErrNotFound) {
				t.Fatalf("DeleteNamed of none: %v", err)
			}
		})
	}
}
