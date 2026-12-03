package fido

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"testing"

	"golang.org/x/term"

	"github.com/lechup/wmanager/verify"
)

// TestSecurityKey is the trial of a real security key (docs/trials.md, trial 1): the key plugged in makes a signing
// key as wmanager-sign key makes one, then signs a statement's hash as wmanager-sign signs one, and the signature is
// checked as the agent checks it. It runs only when asked, at a terminal (the PIN is read from it, not shown):
// WMANAGER_FIDO2_KEY=1. On Linux, built with libfido2: go test -c -tags fido2 ./sign/internal/fido, then
// ./fido.test -test.run TestSecurityKey -test.v; on Windows (Windows' dialog asks the PIN, choose the security key
// there): GOOS=windows go test -c ./sign/internal/fido, then fido.test.exe -test.run TestSecurityKey -test.v in the
// session at the screen. The key keeps the signing key it made (a discoverable one, "wmanager-sign trial"): remove it
// with the key maker's tool or fido2-token -D -i <credential id> if wanted.
func TestSecurityKey(t *testing.T) {
	if os.Getenv("WMANAGER_FIDO2_KEY") == "" {
		t.Skip("WMANAGER_FIDO2_KEY=1 with a security key plugged in, at a terminal")
	}
	trialKey(t, "wmanager-sign trial", func(d Device) string {
		if !d.NeedsPIN() {
			return "" // Windows' dialog, or the key's fingerprint
		}
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("the PIN is read from the terminal: %v", err)
		}
		defer tty.Close()
		fmt.Fprint(tty, "The security key's PIN (not shown): ")
		b, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		if err != nil {
			t.Fatalf("reading the PIN: %v", err)
		}
		return string(b)
	})
}

// trialKey makes a signing key on the authenticator Open finds (the relying party wmanager-sign.invalid, a
// registration's client data), checks it is one wmanager-sign takes (user present and verified, not backup
// eligible, its public key read), then signs a statement's hash with it and checks the signature as the agent does;
// another statement's hash is refused. pin gives the PIN for an authenticator that needs one.
func trialKey(t *testing.T, name string, pin func(Device) string) {
	d, err := Open(func(names []string) (int, error) {
		t.Logf("security keys: %q, the first taken", names)
		return 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	t.Logf("the authenticator: %s (needs a PIN typed here: %v)", d.Name(), d.NeedsPIN())
	p := pin(d)
	user := User{ID: make([]byte, 16), Name: name, DisplayName: "wmanager-sign"}
	rand.Read(user.ID)
	var challenge [32]byte
	rand.Read(challenge[:])
	created := []byte(`{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge[:]) +
		`","origin":"` + verify.Origin + `"}`)
	t.Log("making the key: the PIN (Windows' dialog) and a touch")
	cred, err := d.MakeCredential(user, created, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the key: flags %08b (user present %v, user verified %v, backup eligible %v, backed up %v), credential %d bytes, COSE %d bytes",
		cred.Flags, cred.Flags&FlagUserPresent != 0, cred.Flags&FlagUserVerified != 0, cred.Flags&FlagBackupEligible != 0,
		cred.Flags&FlagBackedUp != 0, len(cred.ID), len(cred.COSE))
	t.Logf("its credential id (base64): %s", base64.StdEncoding.EncodeToString(cred.ID))
	if cred.Flags&FlagUserPresent == 0 || cred.Flags&FlagUserVerified == 0 {
		t.Fatal("not user verified: wmanager-sign refuses such a key")
	}
	if cred.Flags&FlagBackupEligible != 0 {
		t.Fatal("backup eligible (synced): wmanager-sign refuses such a key")
	}
	pk, err := verify.ParseCOSEKey(cred.COSE)
	if err != nil {
		t.Fatalf("its public key: %v", err)
	}
	t.Logf("its fingerprint: %s", verify.Fingerprint(sha256.Sum256(cred.COSE)))

	statement := []byte(`{"format":1,"type":"trial","what":"a signing key signs a statement's hash"}`)
	h := sha256.Sum256(statement)
	clientData := verify.ClientDataJSON(h)
	t.Log("signing: the PIN (Windows' dialog) and a touch")
	as, err := d.Assert(clientData, [][]byte{cred.ID}, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(as) == 0 {
		t.Fatal("no assertion")
	}
	// wmanager-sign finds the key by the credential the signature names (else it tries each key it allowed)
	if !bytes.Equal(as[0].CredentialID, cred.ID) {
		t.Fatalf("the signature names credential %x, not the key's %x", as[0].CredentialID, cred.ID)
	}
	a := verify.Assertion{AuthenticatorData: as[0].AuthenticatorData, ClientDataJSON: clientData, Signature: as[0].Signature}
	if err := verify.CheckAssertion(h, a, pk); err != nil {
		t.Fatalf("the signature, checked as the agent checks it: %v", err)
	}
	t.Log("the signature checks as the agent checks it")
	// Another statement's hash: the same signature is refused
	if verify.CheckAssertion(sha256.Sum256([]byte("another")), a, pk) == nil {
		t.Fatal("the signature checks for another statement")
	}
}
