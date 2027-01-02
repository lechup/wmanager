package winagent

import (
	"errors"
	"fmt"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/internal/tpmkey"
)

// SealKeyName is the computer's sealing key's name (v1.5, part 45a; docs/agent.md, "The sealing keys"): an RSA-2048
// machine key in its TPM that decrypts only, what others seal to the computer opened by it alone.
const SealKeyName = "wmanager-agent-seal"

// The sealing key's security: owned by SYSTEM, usable by SYSTEM alone (trial 20: the elevated administrator
// refused); its owner and the SIDs its access list may name. The tests (an administrator, not SYSTEM) set their own,
// the administrators' too, to make and delete it.
var (
	sealSDDL    = "O:SYD:P(A;;GA;;;SY)"
	sealOwner   = "S-1-5-18"
	sealAllowed = []string{"S-1-5-18"}
)

// SealKey opens the computer's sealing key, or makes it: where there is none, or where the key of the name isn't one
// wmanager made (decrypting only, not exportable, owned by SYSTEM, its access list SYSTEM's alone), which is deleted
// first. made says it was made now: what was sealed to an earlier one can't be opened, and the key is given again.
// Where there is no TPM, ErrNoTPM (the tests' softwareKeys alone use Windows' software key store then).
func SealKey() (k *tpmkey.RSAKey, made bool, err error) {
	store := tpmkey.PlatformProvider
	k, err = tpmkey.OpenRSA(store, SealKeyName)
	if (errors.Is(err, tpmkey.ErrNoProvider) || errors.Is(err, tpmkey.ErrNotSupported)) && softwareKeys {
		store = tpmkey.SoftwareProvider
		k, err = tpmkey.OpenRSA(store, SealKeyName)
	}
	switch {
	case err == nil:
		if why := notOurs(k); why == "" {
			return k, false, nil
		}
		if err := k.Delete(); err != nil {
			return nil, false, fmt.Errorf("a sealing key wmanager didn't make, and it can't be deleted: %w", err)
		}
	case errors.Is(err, tpmkey.ErrNoProvider), errors.Is(err, tpmkey.ErrNotSupported):
		return nil, false, fmt.Errorf("%w: %v", ErrNoTPM, err)
	case !errors.Is(err, tpmkey.ErrNotFound):
		// Of the name but not an RSA-2048 key, or not ours to open: deleted as whatever it is, then made
		if derr := deleteNamed(store); derr != nil {
			return nil, false, fmt.Errorf("the sealing key can't be opened (%v) nor deleted: %w", err, derr)
		}
	}
	k, err = tpmkey.CreateRSA(store, SealKeyName, sealSDDL)
	if errors.Is(err, tpmkey.ErrNoProvider) || errors.Is(err, tpmkey.ErrNotSupported) {
		return nil, false, fmt.Errorf("%w: %v", ErrNoTPM, err)
	}
	if err != nil {
		return nil, false, fmt.Errorf("the TPM couldn't make the sealing key: %w", err)
	}
	if why := notOurs(k); why != "" {
		k.Delete()
		return nil, false, fmt.Errorf("the sealing key made isn't as asked: %s", why)
	}
	return k, true, nil
}

// deleteNamed deletes a key of the sealing key's name that doesn't open as one (an ECDSA key, say).
func deleteNamed(store string) error {
	k, err := tpmkey.Open(store, SealKeyName)
	if errors.Is(err, tpmkey.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return k.Delete()
}

// notOurs says why a key isn't a sealing key wmanager made ("" when it is).
func notOurs(k *tpmkey.RSAKey) string {
	if only, err := k.DecryptOnly(); err != nil || !only {
		return "its usage isn't decryption alone"
	}
	if exp, err := k.Exportable(); err != nil || exp {
		return "it is exportable"
	}
	sd, err := k.Security()
	if err != nil {
		return "its security can't be read"
	}
	if owner, _, err := sd.Owner(); err != nil || owner == nil || owner.String() != sealOwner {
		return "SYSTEM doesn't own it"
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return "it has no access list"
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return "its access list can't be read"
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue // a denial takes nothing away from SYSTEM's
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !slices.Contains(sealAllowed, sid.String()) {
			return "its access list lets " + sid.String() + " use it"
		}
	}
	return ""
}
