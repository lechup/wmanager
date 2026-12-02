package fido

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"testing"

	"github.com/lechup/wmanager/verify"
)

// TestWindowsHello is the trial of Windows Hello (docs/trials.md, trial 1; stage 2c): on a Windows with Hello set
// up, in the session of the person at its screen (Windows' dialog shows there; the PIN typed on it), a signing key
// is made as wmanager-sign key makes one (the relying party wmanager-sign.invalid, a registration's client data),
// then a statement's hash signed as wmanager-sign signs one, and the signature checked as the agent checks it. It
// runs only when asked: WMANAGER_HELLO=1, e.g. GOOS=windows go test -c ./sign/internal/fido, then
// fido.test.exe -test.run TestWindowsHello -test.v on the machine.
func TestWindowsHello(t *testing.T) {
	if os.Getenv("WMANAGER_HELLO") == "" {
		t.Skip("WMANAGER_HELLO=1 on a Windows with Windows Hello set up, at its screen")
	}
	d, err := Open(func(names []string) (int, error) { return 0, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	t.Logf("the authenticator: %s (asks its PIN itself: %v)", d.Name(), !d.NeedsPIN())
	user := User{ID: make([]byte, 16), Name: "wmanager-sign trial", DisplayName: "wmanager-sign"}
	rand.Read(user.ID)
	var challenge [32]byte
	rand.Read(challenge[:])
	created := []byte(`{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge[:]) +
		`","origin":"` + verify.Origin + `"}`)
	t.Log("making the key: type the PIN in Windows' dialog")
	cred, err := d.MakeCredential(user, created, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the key: flags %08b (user present %v, user verified %v, backup eligible %v), credential %d bytes, COSE %d bytes",
		cred.Flags, cred.Flags&FlagUserPresent != 0, cred.Flags&FlagUserVerified != 0, cred.Flags&FlagBackupEligible != 0,
		len(cred.ID), len(cred.COSE))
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

	statement := []byte(`{"format":1,"type":"trial","what":"Windows Hello signs a statement's hash"}`)
	h := sha256.Sum256(statement)
	clientData := verify.ClientDataJSON(h)
	t.Log("signing: type the PIN in Windows' dialog")
	as, err := d.Assert(clientData, [][]byte{cred.ID}, "")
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
