package winagent

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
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
	was := sealSecurity
	sealSecurity.sddl, sealSecurity.owner = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", "S-1-5-32-544"
	sealSecurity.allowed = []string{"S-1-5-18", "S-1-5-32-544"}
	defer func() { sealSecurity, softwareKeys = was, false }()
	clean := func() {
		for _, store := range []string{tpmkey.PlatformProvider, tpmkey.SoftwareProvider} {
			tpmkey.DeleteNamed(store, SealKeyName)
		}
	}
	clean()
	defer clean()
	k, made, replaced, err := SealKey()
	if errors.Is(err, ErrNoTPM) {
		t.Logf("no TPM (%v): refused; the rest in software", err)
		softwareKeys = true
		k, made, replaced, err = SealKey()
	}
	if err != nil || !made || replaced != "" {
		t.Fatalf("made: %v %q %v", made, replaced, err)
	}
	store, pub := k.Provider, k.Public()
	k.Close()
	again, made, replaced, err := SealKey()
	if err != nil || made || replaced != "" || !again.Public().Equal(pub) {
		t.Fatalf("opened again: %v %q %v", made, replaced, err)
	}
	secret := []byte("an AES-256 key, say.")
	ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, again.Public(), secret, nil)
	if got, err := again.Decrypt(ct); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("decrypted: %v", err)
	}
	again.Close()
	// The commands open the key the service made, the same; never make one, nor delete one not wmanager's
	if k, err := OpenSealKey(); err != nil || !k.Public().Equal(pub) {
		t.Fatalf("opened for the commands: %v", err)
	} else {
		k.Close()
	}
	if err := tpmkey.DeleteNamed(store, SealKeyName); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSealKey(); !errors.Is(err, ErrNoSealKey) {
		t.Fatalf("none: %v", err)
	}
	if _, err := tpmkey.OpenRSA(store, SealKeyName); !errors.Is(err, tpmkey.ErrNotFound) {
		t.Fatalf("made by the commands' open: %v", err)
	}
	users, err := tpmkey.CreateRSA(store, SealKeyName, "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	users.Close()
	if _, err := OpenSealKey(); err == nil || !strings.Contains(err.Error(), "S-1-5-32-545") {
		t.Fatalf("one the users may use, for the commands: %v", err)
	}
	if k, err := tpmkey.OpenRSA(store, SealKeyName); err != nil {
		t.Fatalf("deleted by the commands' open: %v", err)
	} else {
		k.Close()
	}
	if k, made, _, err := SealKey(); err != nil || !made {
		t.Fatalf("the service's, in its place: %v %v", made, err)
	} else {
		pub = k.Public()
		k.Close()
	}
	// A key of the name others may use: replaced
	if err := tpmkey.DeleteNamed(store, SealKeyName); err != nil {
		t.Fatal(err)
	}
	if err := tpmkey.DeleteNamed(store, SealKeyName); !errors.Is(err, tpmkey.ErrNotFound) {
		t.Fatalf("deleted twice: %v", err)
	}
	open, err := tpmkey.CreateRSA(store, SealKeyName, "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	openPub := open.Public()
	open.Close()
	k, made, replaced, err = SealKey()
	if err != nil || !made || !strings.Contains(replaced, "S-1-5-32-545") || k.Public().Equal(openPub) {
		t.Fatalf("one the users may use, replaced: %v %q %v", made, replaced, err)
	}
	k.Delete()
	// An ECDSA key of the name: of another kind, replaced
	ec, err := tpmkey.CreateSecured(store, SealKeyName, keySDDL)
	if err != nil {
		t.Fatal(err)
	}
	ec.Close()
	k, made, replaced, err = SealKey()
	if err != nil || !made || !strings.Contains(replaced, "another kind") {
		t.Fatalf("an ECDSA key of the name, replaced: %v %q %v", made, replaced, err)
	}
	k.Close()
	if _, err := tpmkey.Open(store, SealKeyName); err == nil {
		t.Fatal("the ECDSA key left")
	}
	// With another owner wanted (SYSTEM, as the service's): the tests' key isn't taken, and the one made in its place,
	// read back otherwise than wanted, is refused rather than made again at each start
	sealSecurity.owner = "S-1-5-18"
	if k, made, _, err := SealKey(); !errors.Is(err, ErrSealKeyMadeWrong) {
		if k != nil {
			k.Close()
		}
		t.Fatalf("a key SYSTEM doesn't own taken (made %v): %v", made, err)
	}
	if _, err := tpmkey.OpenRSA(store, SealKeyName); !errors.Is(err, tpmkey.ErrNotFound) {
		t.Fatalf("the key made and refused is left: %v", err)
	}
	sealSecurity.owner = "S-1-5-32-544"
}
