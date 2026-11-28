package winagent

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/internal/tpmkey"
)

// KeyName is the computer's key's name in its key store: a machine key.
const KeyName = "wmanager-agent"

// keySDDL is the key's security, set when it is made: owned by the administrators, usable by SYSTEM and them only.
const keySDDL = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)"

// ErrForeignKey is a key of the agent's name that isn't one wmanager-agent made: another owner, others let use it,
// or a private key that can be exported. A standard user can make a machine key of any name in the software store,
// with a private key they have: enrolling with it would let them pass for the computer.
var ErrForeignKey = errors.New("a key named " + KeyName + " is there that wmanager-agent didn't make")

// OpenKey opens the computer's key in the key store its identity names, and checks it is the agent's.
func OpenKey(store string) (*tpmkey.Key, error) {
	if store != tpmkey.PlatformProvider && store != tpmkey.SoftwareProvider {
		return nil, fmt.Errorf("the computer's key store %q is not one wmanager-agent uses", store)
	}
	k, err := tpmkey.Open(store, KeyName)
	if err != nil {
		return nil, err
	}
	if err := trusted(k); err != nil {
		k.Close()
		return nil, err
	}
	return k, nil
}

// KeyForEnrollment is the key to enroll the computer with: the agent's own key if it has one already (an enrollment
// run again after its answer was lost: the server takes the same key again), else a new one made in the TPM, else,
// with no TPM that can make it, in Windows' software key store. A key of the name that isn't the agent's is deleted
// first, or refused when it can't be. tpmErr says why the TPM wasn't used, when it wasn't.
func KeyForEnrollment() (k *tpmkey.Key, tpmErr error, err error) {
	for _, store := range []string{tpmkey.PlatformProvider, tpmkey.SoftwareProvider} {
		k, err := tpmkey.Open(store, KeyName)
		if errors.Is(err, tpmkey.ErrNotFound) {
			continue
		}
		if err != nil {
			if store == tpmkey.PlatformProvider {
				tpmErr = err // no TPM, or one that can't be used
				continue
			}
			return nil, tpmErr, err
		}
		if terr := trusted(k); terr != nil {
			if derr := k.Delete(); derr != nil {
				return nil, tpmErr, fmt.Errorf("%w (%v), and it can't be deleted: %v", ErrForeignKey, terr, derr)
			}
			continue
		}
		return k, nil, nil
	}
	k, err = tpmkey.CreateSecured(tpmkey.PlatformProvider, KeyName, keySDDL)
	if err == nil {
		return k, nil, nil
	}
	tpmErr = err
	k, err = tpmkey.CreateSecured(tpmkey.SoftwareProvider, KeyName, keySDDL)
	if err != nil {
		return nil, tpmErr, fmt.Errorf("no key in the TPM (%v) nor in software: %w", tpmErr, err)
	}
	return k, tpmErr, nil
}

// trusted checks a key is the agent's: owned by SYSTEM or the administrators, usable by them only, its private key
// not exportable.
func trusted(k *tpmkey.Key) error {
	sd, err := k.Security()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrForeignKey, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(systemSID) && !owner.Equals(adminsSID) {
		return fmt.Errorf("%w: its owner is %v", ErrForeignKey, owner)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("%w: no access list", ErrForeignKey)
	}
	if err := onlyAdminsIn(dacl, "the key"); err != nil {
		return fmt.Errorf("%w: %v", ErrForeignKey, err)
	}
	if exp, err := k.Exportable(); err != nil || exp {
		return fmt.Errorf("%w: its private key can be exported", ErrForeignKey)
	}
	return nil
}

// onlyAdminsIn refuses an access list that lets anyone but SYSTEM and the administrators in.
func onlyAdminsIn(dacl *windows.ACL, what string) error {
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue // takes away only
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.Equals(systemSID) && !sid.Equals(adminsSID) {
				return fmt.Errorf("%s lets %s in", what, sid.String())
			}
		default:
			return fmt.Errorf("%s has an access entry of kind %d", what, ace.Header.AceType)
		}
	}
	return nil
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
