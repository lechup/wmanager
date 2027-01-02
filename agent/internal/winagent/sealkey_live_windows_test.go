package winagent

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/lechup/wmanager/internal/tpmkey"
)

// The sealing key as the service makes it, in the TPM, with its own security (SYSTEM's alone), for a test machine's
// trial (v1.5, part 45a-4): WMANAGER_TEST_SEAL_LIVE=make, as SYSTEM, makes it (none before), opens it again and
// seals a secret to it; =again, as SYSTEM, after a restart, opens the same and opens the secret; =admin, as the
// elevated administrator, is refused it, nothing deleted; =probe, as SYSTEM, logs what the TPM reads back of a key
// made so under another name, and deletes it; =clean, as SYSTEM, deletes it. What it keeps between the
// steps is in WMANAGER_TEST_SEAL_DIR.
func TestSealKeyLive(t *testing.T) {
	step, dir := os.Getenv("WMANAGER_TEST_SEAL_LIVE"), os.Getenv("WMANAGER_TEST_SEAL_DIR")
	if step == "" || dir == "" {
		t.Skip("WMANAGER_TEST_SEAL_LIVE=make|again|admin|probe|clean and WMANAGER_TEST_SEAL_DIR: a test machine's trial")
	}
	system, err := RunningAsSystem()
	if err != nil {
		t.Fatal(err)
	}
	if system != (step != "admin") {
		t.Fatalf("step %s as SYSTEM: %v", step, system)
	}
	secret := []byte("a 20-byte TOTP key..")
	pubFile, ctFile := filepath.Join(dir, "seal.pub"), filepath.Join(dir, "seal.ct")
	check := func(k *tpmkey.RSAKey) {
		t.Helper()
		if k.Provider != tpmkey.PlatformProvider {
			t.Fatalf("in %s, not the TPM", k.Provider)
		}
		sd, err := k.Security()
		if err != nil {
			t.Fatal(err)
		}
		only, _ := k.DecryptOnly()
		exp, _ := k.Exportable()
		why, err := notOurs(k)
		t.Logf("security %s, decrypt only %v, exportable %v", sd, only, exp)
		if err != nil || why != "" || !only || exp {
			t.Fatalf("not as asked: %q %v", why, err)
		}
	}
	switch step {
	case "make":
		for _, store := range []string{tpmkey.PlatformProvider, tpmkey.SoftwareProvider} {
			tpmkey.DeleteNamed(store, SealKeyName)
		}
		k, made, replaced, err := SealKey()
		if err != nil || !made || replaced != "" {
			t.Fatalf("made: %v %q %v", made, replaced, err)
		}
		check(k)
		pub := k.Public()
		k.Close()
		again, made, _, err := SealKey()
		if err != nil || made || !again.Public().Equal(pub) {
			t.Fatalf("opened again: %v %v", made, err)
		}
		again.Close()
		o, err := OpenSealKey()
		if err != nil || !o.Public().Equal(pub) {
			t.Fatalf("opened for the commands: %v", err)
		}
		ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, secret, nil)
		if got, err := o.Decrypt(ct); err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("decrypted: %v", err)
		}
		o.Close()
		der, _ := x509.MarshalPKIXPublicKey(pub)
		if err := os.WriteFile(pubFile, der, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ctFile, ct, 0o600); err != nil {
			t.Fatal(err)
		}
	case "again":
		der, err := os.ReadFile(pubFile)
		if err != nil {
			t.Fatal(err)
		}
		ct, err := os.ReadFile(ctFile)
		if err != nil {
			t.Fatal(err)
		}
		k, made, replaced, err := SealKey()
		if err != nil || made || replaced != "" {
			t.Fatalf("after the restart: %v %q %v", made, replaced, err)
		}
		check(k)
		if got, _ := x509.MarshalPKIXPublicKey(k.Public()); !bytes.Equal(got, der) {
			t.Fatal("another key")
		}
		if got, err := k.Decrypt(ct); err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("the secret sealed before: %v", err)
		}
		k.Close()
	case "admin":
		if _, err := OpenSealKey(); err == nil || errors.Is(err, ErrNoSealKey) {
			t.Fatalf("the administrator opened it, or found none: %v", err)
		} else {
			t.Logf("refused: %v", err)
		}
		if k, _, _, err := SealKey(); err == nil {
			k.Close()
			t.Fatal("the administrator had the service's")
		} else {
			t.Logf("the service's way, refused: %v", err)
		}
	case "probe": // what the TPM reads back of a key made as the service makes it, another name
		name := SealKeyName + "-probe"
		tpmkey.DeleteNamed(tpmkey.PlatformProvider, name)
		k, err := tpmkey.CreateRSA(tpmkey.PlatformProvider, name, sealSecurity.sddl)
		if err != nil {
			t.Fatal(err)
		}
		u, uerr := k.Usage()
		only, _ := k.DecryptOnly()
		exp, eerr := k.Exportable()
		sd, serr := k.Security()
		t.Logf("made: usage %#x %v, decrypt only %v, exportable %v %v, security %v %v", u, uerr, only, exp, eerr, sd, serr)
		k.Close()
		k, err = tpmkey.OpenRSA(tpmkey.PlatformProvider, name)
		if err != nil {
			t.Fatal(err)
		}
		u, uerr = k.Usage()
		only, _ = k.DecryptOnly()
		sd, serr = k.Security()
		t.Logf("opened again: usage %#x %v, decrypt only %v, security %v %v", u, uerr, only, sd, serr)
		k.Close()
		tpmkey.DeleteNamed(tpmkey.PlatformProvider, name)
	case "clean":
		if err := tpmkey.DeleteNamed(tpmkey.PlatformProvider, SealKeyName); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("no step %q", step)
	}
}
