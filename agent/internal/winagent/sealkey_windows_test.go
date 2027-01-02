package winagent

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/internal/tpmkey"
)

// The sealing key: made once (in the TPM, or in software by the tests' leave where there is none), the same opened
// again and decrypting what is sealed to it; a key of its name wmanager didn't make (an ECDSA one, one others may
// use) replaced; none without a TPM and the leave. A machine key of the real name, so only where asked (CI, a test
// machine); as an administrator, not SYSTEM, the security the tests' own.
func TestSealKey(t *testing.T) {
	if os.Getenv("WMANAGER_TEST_MACHINE") != "1" {
		t.Skip("WMANAGER_TEST_MACHINE=1, as an administrator: it makes and deletes the machine's sealing key")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("WMANAGER_TEST_MACHINE=1 needs an administrator")
	}
	sddl, owner, allowed := sealSDDL, sealOwner, sealAllowed
	sealSDDL, sealOwner, sealAllowed = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", "S-1-5-32-544", []string{"S-1-5-18", "S-1-5-32-544"}
	defer func() { sealSDDL, sealOwner, sealAllowed, softwareKeys = sddl, owner, allowed, false }()
	clean := func() {
		for _, store := range []string{tpmkey.PlatformProvider, tpmkey.SoftwareProvider} {
			if k, err := tpmkey.Open(store, SealKeyName); err == nil {
				k.Delete()
			} else if k, err := tpmkey.OpenRSA(store, SealKeyName); err == nil {
				k.Delete()
			}
		}
	}
	clean()
	defer clean()
	k, made, err := SealKey()
	if errors.Is(err, ErrNoTPM) {
		t.Logf("no TPM (%v): refused; the rest in software", err)
		softwareKeys = true
		k, made, err = SealKey()
	}
	if err != nil || !made {
		t.Fatalf("made: %v %v", made, err)
	}
	store, pub := k.Provider, k.Public()
	k.Close()
	again, made, err := SealKey()
	if err != nil || made || !again.Public().Equal(pub) {
		t.Fatalf("opened again: %v %v", made, err)
	}
	secret := []byte("an AES-256 key, say.")
	ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, again.Public(), secret, nil)
	if got, err := again.Decrypt(ct); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("decrypted: %v", err)
	}
	again.Close()
	// A key of the name others may use: replaced
	if err := deleteNamed(store); err != nil {
		t.Fatal(err)
	}
	if k, err := tpmkey.OpenRSA(store, SealKeyName); err == nil {
		k.Delete()
	}
	open, err := tpmkey.CreateRSA(store, SealKeyName, "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	openPub := open.Public()
	open.Close()
	k, made, err = SealKey()
	if err != nil || !made || k.Public().Equal(openPub) {
		t.Fatalf("one the users may use, replaced: %v %v", made, err)
	}
	k.Delete()
	// An ECDSA key of the name: replaced
	ec, err := tpmkey.CreateSecured(store, SealKeyName, keySDDL)
	if err != nil {
		t.Fatal(err)
	}
	ec.Close()
	k, made, err = SealKey()
	if err != nil || !made {
		t.Fatalf("an ECDSA key of the name, replaced: %v %v", made, err)
	}
	k.Close()
	if _, err := tpmkey.Open(store, SealKeyName); err == nil {
		t.Fatal("the ECDSA key left")
	}
	// With another owner wanted (SYSTEM, as the service's): the tests' key isn't taken
	sealOwner = "S-1-5-18"
	if k, made, err := SealKey(); err == nil {
		k.Close()
		t.Fatalf("a key SYSTEM doesn't own taken (made %v)", made)
	}
	sealOwner = "S-1-5-32-544"
}
