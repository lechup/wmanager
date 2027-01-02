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

// sealSecurity is the sealing key's: owned by SYSTEM, usable by SYSTEM alone (trial 20: the elevated administrator
// refused); its owner and the SIDs its access list may let use it. The tests (an administrator, not SYSTEM) set their
// own, the administrators' too, to make and delete it; a struct, so no build flag sets it.
var sealSecurity = struct {
	sddl, owner string
	allowed     []string
}{"O:SYD:P(A;;GA;;;SY)", "S-1-5-18", []string{"S-1-5-18"}}

// SealKey opens the computer's sealing key, or makes it: where there is none, or where the key of the name isn't one
// wmanager made (not RSA-2048 with 65537, usable for more than decryption, exportable, another owner, anyone else let
// use it), which is deleted first. A key whose properties can't be read is kept, and the error given: a key deleted
// can't open what was sealed to it. made says it was made now: what was sealed to an earlier one can't be opened, and
// the key is given again; replaced, why the one of its name before wasn't taken ("": there was none). Where there is
// no TPM, ErrNoTPM (the tests' softwareKeys alone use Windows' software key store then).
func SealKey() (k *tpmkey.RSAKey, made bool, replaced string, err error) {
	store := tpmkey.PlatformProvider
	k, err = tpmkey.OpenRSA(store, SealKeyName)
	if errors.Is(err, tpmkey.ErrNoProvider) && softwareKeys {
		store = tpmkey.SoftwareProvider
		k, err = tpmkey.OpenRSA(store, SealKeyName)
	}
	why := ""
	switch {
	case errors.Is(err, tpmkey.ErrNoProvider):
		return nil, false, "", fmt.Errorf("%w: %v", ErrNoTPM, err)
	case errors.Is(err, tpmkey.ErrNotFound):
	case errors.Is(err, tpmkey.ErrWrongKind):
		why = err.Error()
	case err != nil:
		return nil, false, "", fmt.Errorf("the sealing key can't be opened (kept): %w", err)
	default:
		var rerr error
		if why, rerr = notOurs(k); rerr != nil {
			k.Close()
			return nil, false, "", fmt.Errorf("the sealing key's properties can't be read (kept): %w", rerr)
		}
		if why == "" {
			return k, false, "", nil
		}
		k.Close()
	}
	if why != "" {
		if err := tpmkey.DeleteNamed(store, SealKeyName); err != nil && !errors.Is(err, tpmkey.ErrNotFound) {
			return nil, false, "", fmt.Errorf("a sealing key wmanager didn't make (%s), and it can't be deleted: %w", why, err)
		}
	}
	k, err = tpmkey.CreateRSA(store, SealKeyName, sealSecurity.sddl)
	if errors.Is(err, tpmkey.ErrNoProvider) {
		return nil, false, "", fmt.Errorf("%w: %v", ErrNoTPM, err)
	}
	if err != nil {
		return nil, false, "", fmt.Errorf("the TPM couldn't make the sealing key: %w", err)
	}
	k.Close()
	// Opened again as the next start opens it, and checked so: a key whose properties read otherwise than asked would
	// be made again at each start, what was sealed to it lost each time
	k, err = tpmkey.OpenRSA(store, SealKeyName)
	if err == nil {
		wrong, rerr := notOurs(k)
		if rerr == nil && wrong == "" {
			return k, true, why, nil
		}
		k.Close()
		if err = rerr; err == nil {
			err = errors.New(wrong)
		}
	}
	tpmkey.DeleteNamed(store, SealKeyName)
	return nil, false, "", fmt.Errorf("%w: %v", ErrSealKeyMadeWrong, err)
}

// ErrSealKeyMadeWrong is a sealing key the TPM made that reads otherwise than asked, deleted: made again, it would
// read so again.
var ErrSealKeyMadeWrong = errors.New("the sealing key made doesn't read as asked")

// ErrNoSealKey is a computer whose sealing key the service hasn't made (yet).
var ErrNoSealKey = errors.New("the computer has no sealing key yet: the service makes it")

// OpenSealKey opens the computer's sealing key as the service made it, for the commands seal and open (v1.5, part
// 45a-4): never made nor deleted here, as the service alone does, and gives the server the one it made. One that
// isn't wmanager's is refused, left for the service to replace.
func OpenSealKey() (*tpmkey.RSAKey, error) {
	k, err := tpmkey.OpenRSA(tpmkey.PlatformProvider, SealKeyName)
	if errors.Is(err, tpmkey.ErrNoProvider) && softwareKeys {
		k, err = tpmkey.OpenRSA(tpmkey.SoftwareProvider, SealKeyName)
	}
	switch {
	case errors.Is(err, tpmkey.ErrNoProvider):
		return nil, fmt.Errorf("%w: %v", ErrNoTPM, err)
	case errors.Is(err, tpmkey.ErrNotFound):
		return nil, ErrNoSealKey
	case err != nil:
		return nil, fmt.Errorf("the sealing key can't be opened: %w", err)
	}
	why, err := notOurs(k)
	if err == nil && why != "" {
		err = fmt.Errorf("a sealing key wmanager didn't make (%s): the service replaces it", why)
	}
	if err != nil {
		k.Close()
		return nil, err
	}
	return k, nil
}

// notOurs says why an RSA-2048 key isn't a sealing key wmanager made ("" when it is), or that its properties can't be
// read (err: nothing said of it).
func notOurs(k *tpmkey.RSAKey) (string, error) {
	only, err := k.DecryptOnly()
	if err != nil {
		return "", err
	}
	if !only {
		usage, _ := k.Usage()
		return fmt.Sprintf("its usage isn't decryption alone (%#x)", usage), nil
	}
	exp, err := k.Exportable()
	if err != nil {
		return "", err
	}
	if exp {
		return "it is exportable", nil
	}
	sd, err := k.Security()
	if err != nil {
		return "", err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return "", err
	}
	if owner == nil || owner.String() != sealSecurity.owner {
		return "another account owns it", nil
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return "", err
	}
	if dacl == nil {
		return "it has no access list: anyone may use it", nil
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return "", err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE: // takes nothing away from SYSTEM's
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)); !slices.Contains(sealSecurity.allowed, sid.String()) {
				return "its access list lets " + sid.String() + " use it", nil
			}
		default:
			return fmt.Sprintf("its access list has an entry of another kind (%d)", ace.Header.AceType), nil
		}
	}
	return "", nil
}
