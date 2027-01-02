package winagent

import (
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/tpmkey"
)

// KeyName is the computer's key's name in its key store: a machine key.
const KeyName = "wmanager-agent"

// keySDDL is the key's security, set when it is made where the key store lets it be: owned by the administrators,
// usable by SYSTEM and them only.
const keySDDL = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)"

// KeyFile, in the agent's folder, names the key an enrollment made, before the server is asked: an enrollment run
// again (its answer lost) takes that key again, and no other.
const KeyFile = "key.json"

// ErrNoTPM is a computer with no TPM, or one whose TPM can't make the computer's key: wmanager isn't installed there
// (decided 2027-01-02: Windows 11 needs a TPM; the sealing keys of v1.5's second factor are the TPM's).
var ErrNoTPM = errors.New("the computer has no TPM that can make its key")

// softwareKeys lets an enrollment where there is no TPM make its key in Windows' software key store: for the tests
// alone (CI's runner has no TPM), never set otherwise.
var softwareKeys = false

// ErrForeignKey is a key of the agent's name that the agent's folder doesn't name: a leftover, or one a standard
// user made (they can make a machine key of any name in the software store, with a private key they hold:
// enrolling with it would let them pass for the computer). It is deleted; this is a key that can't be.
var ErrForeignKey = errors.New("a key named " + KeyName + " is there that wmanager-agent didn't make")

type keyRecord struct {
	Store    string `json:"store"`
	Computer string `json:"computer"` // the key's id: the SHA-256 of its public key
}

// OpenKey opens the computer's key in the key store its identity names; agent.Load checks it is the key the
// computer enrolled with. The software store is still taken: an identity made before a TPM was needed, or by the
// tests, keeps its key there.
func OpenKey(store string) (*tpmkey.Key, error) {
	if store != tpmkey.PlatformProvider && store != tpmkey.SoftwareProvider {
		return nil, fmt.Errorf("the computer's key store %q is not one wmanager-agent uses", store)
	}
	return tpmkey.Open(store, KeyName)
}

// KeyForEnrollment is the key to enroll the computer with, its folder dir made and checked already: the key an
// earlier enrollment made, as the folder names it (its answer lost: the server takes the same key again); else a
// new one made in the TPM. Where there is no TPM, or it can't make an ECDSA P-256 key, ErrNoTPM: no enrollment
// (the tests' softwareKeys alone make it in Windows' software key store then). Any other key of the name is deleted
// first, in either store. tpmErr says why the TPM wasn't used, when it wasn't.
func KeyForEnrollment(dir string) (k *tpmkey.Key, tpmErr error, err error) {
	var rec keyRecord
	if b, err := os.ReadFile(filepath.Join(dir, KeyFile)); err == nil {
		json.Unmarshal(b, &rec) // a record that doesn't read names no key
	}
	var named *tpmkey.Key // the key the folder names, once every other of the name is deleted
	for _, store := range []string{tpmkey.PlatformProvider, tpmkey.SoftwareProvider} {
		k, err := tpmkey.Open(store, KeyName)
		switch {
		case errors.Is(err, tpmkey.ErrNotFound):
			continue
		case errors.Is(err, tpmkey.ErrNoProvider) && store == tpmkey.PlatformProvider:
			tpmErr = err // no TPM
			continue
		case err != nil:
			if named != nil {
				named.Close()
			}
			return nil, tpmErr, fmt.Errorf("%w, and it can't be opened: %v", ErrForeignKey, err)
		}
		if id, err := keyID(k); err == nil && rec.Store == store && rec.Computer == id &&
			(store == tpmkey.PlatformProvider || softwareKeys) {
			named = k
			continue
		}
		if err := k.Delete(); err != nil {
			if named != nil {
				named.Close()
			}
			return nil, tpmErr, fmt.Errorf("%w, and it can't be deleted: %v", ErrForeignKey, err)
		}
	}
	if named != nil {
		return named, tpmErr, nil
	}
	k, err = tpmkey.CreateSecured(tpmkey.PlatformProvider, KeyName, keySDDL)
	switch {
	case err == nil:
		tpmErr = nil
	case (errors.Is(err, tpmkey.ErrNoProvider) || errors.Is(err, tpmkey.ErrNotSupported)) && !softwareKeys:
		return nil, err, fmt.Errorf("%w: %v", ErrNoTPM, err)
	case errors.Is(err, tpmkey.ErrNoProvider), errors.Is(err, tpmkey.ErrNotSupported):
		tpmErr = err
		if k, err = tpmkey.CreateSecured(tpmkey.SoftwareProvider, KeyName, keySDDL); err != nil {
			return nil, tpmErr, fmt.Errorf("no key in the TPM (%v) nor in software: %w", tpmErr, err)
		}
	default:
		return nil, nil, fmt.Errorf("the TPM couldn't make the computer's key: %w", err)
	}
	id, err := keyID(k)
	if err == nil {
		err = writeKeyRecord(dir, keyRecord{Store: k.Provider, Computer: id})
	}
	if err != nil {
		k.Delete()
		return nil, tpmErr, err
	}
	return k, tpmErr, nil
}

func keyID(k *tpmkey.Key) (string, error) {
	spki, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		return "", err
	}
	return agentproto.ID(spki), nil
}

func writeKeyRecord(dir string, rec keyRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, KeyFile+".new")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, KeyFile)); err != nil {
		return err
	}
	// The administrators', whoever runs the enrollment: else, cut short, its next run wouldn't trust the folder
	return OwnFiles(dir)
}

// DeleteKey deletes the computer's key from every store it may be in.
func DeleteKey() error {
	var errs []error
	for _, store := range []string{tpmkey.PlatformProvider, tpmkey.SoftwareProvider} {
		k, err := tpmkey.Open(store, KeyName)
		if errors.Is(err, tpmkey.ErrNotFound) || errors.Is(err, tpmkey.ErrNoProvider) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := k.Delete(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
