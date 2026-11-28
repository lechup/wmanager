package winagent

import (
	"errors"
	"fmt"

	"github.com/lechup/wmanager/internal/tpmkey"
)

// KeyName is the computer's key's name in its key store: a machine key, which only SYSTEM and the administrators
// can use.
const KeyName = "wmanager-agent"

// OpenKey opens the computer's key in the key store its identity names.
func OpenKey(store string) (*tpmkey.Key, error) {
	if store != tpmkey.PlatformProvider && store != tpmkey.SoftwareProvider {
		return nil, fmt.Errorf("the computer's key store %q is not one wmanager-agent uses", store)
	}
	return tpmkey.Open(store, KeyName)
}

// KeyForEnrollment is the key to enroll the computer with: the one it has already (an enrollment run again after its
// answer was lost: the server takes the same key again), else a new one in the TPM, else, with no TPM that can make
// it, a new one in Windows' software key store. tpmErr says why the TPM wasn't used, when it wasn't.
func KeyForEnrollment() (k *tpmkey.Key, tpmErr error, err error) {
	for _, store := range []string{tpmkey.PlatformProvider, tpmkey.SoftwareProvider} {
		k, err := tpmkey.Open(store, KeyName)
		if err == nil {
			return k, nil, nil
		}
		if !errors.Is(err, tpmkey.ErrNotFound) && store == tpmkey.PlatformProvider {
			tpmErr = err // no TPM, or one that can't be used: the software store is tried next
		}
	}
	k, err = tpmkey.Create(tpmkey.PlatformProvider, KeyName)
	if err == nil {
		return k, nil, nil
	}
	tpmErr = err
	k, err = tpmkey.Create(tpmkey.SoftwareProvider, KeyName)
	if err != nil {
		return nil, tpmErr, fmt.Errorf("no key in the TPM (%v) nor in software: %w", tpmErr, err)
	}
	return k, tpmErr, nil
}

// DeleteKey deletes the computer's key from every store it may be in.
func DeleteKey() error {
	var errs []error
	for _, store := range []string{tpmkey.PlatformProvider, tpmkey.SoftwareProvider} {
		k, err := tpmkey.Open(store, KeyName)
		if errors.Is(err, tpmkey.ErrNotFound) {
			continue
		}
		if err != nil {
			if store == tpmkey.SoftwareProvider {
				errs = append(errs, err)
			}
			continue // no TPM to open
		}
		if err := k.Delete(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
