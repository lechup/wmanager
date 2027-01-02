// Package tpmkey keeps the computer's key in the TPM, through Windows' Platform Crypto Provider (NCrypt). The key
// is made on the computer and can't leave the TPM; the computer's id is the SHA-256 of its public key
// (docs/architecture.md, "Enrolling a computer").
package tpmkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Provider names of NCrypt.
const (
	PlatformProvider = "Microsoft Platform Crypto Provider" // the TPM
	SoftwareProvider = "Microsoft Software Key Storage Provider"
)

const (
	ncryptMachineKeyFlag   = 0x20
	ncryptOverwriteKeyFlag = 0x80
	ncryptSilentFlag       = 0x40
	bcryptECDSAP256Magic   = 0x31534345 // "ECS1"
	ntePermissionDenied    = 0x80090010
	nteBadKeyset           = 0x80090016
	nteExists              = 0x8009000F
	nteNotSupported        = 0x80090029
	nteBadType             = 0x8009000A
)

var (
	ncrypt                        = windows.NewLazySystemDLL("ncrypt.dll")
	procNCryptOpenStorageProvider = ncrypt.NewProc("NCryptOpenStorageProvider")
	procNCryptCreatePersistedKey  = ncrypt.NewProc("NCryptCreatePersistedKey")
	procNCryptOpenKey             = ncrypt.NewProc("NCryptOpenKey")
	procNCryptFinalizeKey         = ncrypt.NewProc("NCryptFinalizeKey")
	procNCryptExportKey           = ncrypt.NewProc("NCryptExportKey")
	procNCryptSignHash            = ncrypt.NewProc("NCryptSignHash")
	procNCryptDeleteKey           = ncrypt.NewProc("NCryptDeleteKey")
	procNCryptFreeObject          = ncrypt.NewProc("NCryptFreeObject")
	procNCryptGetProperty         = ncrypt.NewProc("NCryptGetProperty")
	procNCryptSetProperty         = ncrypt.NewProc("NCryptSetProperty")
)

// Errors.
var (
	ErrNotFound = errors.New("tpmkey: no such key")
	ErrExists   = errors.New("tpmkey: a key of that name exists already")
	// ErrNoProvider is a key store that can't be opened: on a computer without a TPM, the TPM's.
	ErrNoProvider = errors.New("tpmkey: the key store can't be opened")
	// ErrNotSupported is something the key store doesn't do (an old TPM without ECDSA P-256, a property it lacks).
	ErrNotSupported = errors.New("tpmkey: not supported by the key store")
	// ErrWrongKind is a key of the name that isn't of the kind asked (an ECDSA key opened as a sealing key, an RSA key
	// of another size or exponent).
	ErrWrongKind = errors.New("tpmkey: a key of another kind")
	// errBadType is NTE_BAD_TYPE of any call; only a public key's export tells ErrWrongKind by it (loadRSA).
	errBadType = errors.New("tpmkey: of a bad type")
)

// Key is a machine key in an NCrypt provider. Only SYSTEM and administrators can use a machine key.
type Key struct {
	prov, key uintptr
	Provider  string
	pub       *ecdsa.PublicKey
}

func status(op string, r uintptr) error {
	if r == 0 {
		return nil
	}
	switch uint32(r) {
	case nteBadKeyset:
		return fmt.Errorf("tpmkey: %s: %w", op, ErrNotFound)
	case nteExists:
		return fmt.Errorf("tpmkey: %s: %w", op, ErrExists)
	case nteNotSupported:
		return fmt.Errorf("tpmkey: %s: %w", op, ErrNotSupported)
	case nteBadType:
		return fmt.Errorf("tpmkey: %s: %w", op, errBadType)
	case ntePermissionDenied:
		return fmt.Errorf("tpmkey: %s: permission denied by the key's access list (the computer's key: SYSTEM and the administrators; the sealing key: SYSTEM alone)", op)
	}
	return fmt.Errorf("tpmkey: %s: status %#x", op, uint32(r))
}

func openProvider(name string) (uintptr, error) {
	var h uintptr
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	r, _, _ := procNCryptOpenStorageProvider.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(n)), 0)
	if err := status("open "+name, r); err != nil {
		return 0, fmt.Errorf("%w (%v)", ErrNoProvider, err)
	}
	return h, nil
}

// Create makes a new ECDSA P-256 machine key of that name in the provider. It refuses when the name is taken:
// the computer's key is its identity, and losing it means enrolling the computer again.
func Create(provider, name string) (*Key, error) { return create(provider, name, 0, "") }

// CreateSecured is Create with the key's security given (SDDL, its owner and access list), set before the key is
// finalized: no one else can use it in between. A key store that can't set it keeps its own for machine keys.
func CreateSecured(provider, name, sddl string) (*Key, error) { return create(provider, name, 0, sddl) }

// Replace makes a new key of that name, replacing one that exists. Only for keys that may be lost, such as the
// trials'.
func Replace(provider, name string) (*Key, error) {
	return create(provider, name, ncryptOverwriteKeyFlag, "")
}

func create(provider, name string, flags uintptr, sddl string) (*Key, error) {
	prov, err := openProvider(provider)
	if err != nil {
		return nil, err
	}
	alg, _ := windows.UTF16PtrFromString("ECDSA_P256")
	kn, err := windows.UTF16PtrFromString(name)
	if err != nil {
		free(prov)
		return nil, err
	}
	var key uintptr
	r, _, _ := procNCryptCreatePersistedKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(alg)),
		uintptr(unsafe.Pointer(kn)), 0, ncryptMachineKeyFlag|flags)
	if err := status("create key", r); err != nil {
		free(prov)
		return nil, err
	}
	if sddl != "" {
		// A key store that doesn't let a key's security be set keeps its own for machine keys
		if err := setSecurity(key, sddl); err != nil && !errors.Is(err, ErrNotSupported) {
			free(key)
			free(prov)
			return nil, err
		}
	}
	// Not exportable is the default; the TPM provider can't export a private key anyway.
	r, _, _ = procNCryptFinalizeKey.Call(key, ncryptSilentFlag)
	if err := status("finalize key", r); err != nil {
		free(key)
		free(prov)
		return nil, err
	}
	return load(prov, key, provider)
}

// Open opens an existing machine key.
func Open(provider, name string) (*Key, error) {
	prov, err := openProvider(provider)
	if err != nil {
		return nil, err
	}
	kn, err := windows.UTF16PtrFromString(name)
	if err != nil {
		free(prov)
		return nil, err
	}
	var key uintptr
	r, _, _ := procNCryptOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(kn)), 0,
		ncryptMachineKeyFlag|ncryptSilentFlag)
	if err := status("open key", r); err != nil {
		free(prov)
		return nil, err
	}
	return load(prov, key, provider)
}

func load(prov, key uintptr, provider string) (*Key, error) {
	k := &Key{prov: prov, key: key, Provider: provider}
	blob, err := k.export()
	if err != nil {
		k.Close()
		return nil, err
	}
	// BCRYPT_ECCKEY_BLOB: magic, key size in bytes, then X and Y.
	if len(blob) != 8+64 || binary.LittleEndian.Uint32(blob) != bcryptECDSAP256Magic ||
		binary.LittleEndian.Uint32(blob[4:]) != 32 {
		k.Close()
		return nil, fmt.Errorf("tpmkey: unexpected public key blob of %d bytes", len(blob))
	}
	k.pub, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, blob[8:]...))
	if err != nil {
		k.Close()
		return nil, fmt.Errorf("tpmkey: %w", err)
	}
	return k, nil
}

func (k *Key) export() ([]byte, error) { return exportPublic(k.key, "ECCPUBLICBLOB") }

// exportPublic exports a key's public key as the blob type names it.
func exportPublic(key uintptr, blobType string) ([]byte, error) {
	typ, _ := windows.UTF16PtrFromString(blobType)
	var n uint32
	r, _, _ := procNCryptExportKey.Call(key, 0, uintptr(unsafe.Pointer(typ)), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0)
	if err := status("export public key", r); err != nil {
		return nil, err
	}
	if n == 0 || n > 4096 {
		return nil, fmt.Errorf("tpmkey: public key blob of %d bytes", n)
	}
	buf := make([]byte, n)
	r, _, _ = procNCryptExportKey.Call(key, 0, uintptr(unsafe.Pointer(typ)), 0, uintptr(unsafe.Pointer(&buf[0])),
		uintptr(n), uintptr(unsafe.Pointer(&n)), 0)
	if err := status("export public key", r); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

const securityInfo = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION

// setSecurity sets a key's owner and access list.
func setSecurity(key uintptr, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("tpmkey: %w", err)
	}
	prop, _ := windows.UTF16PtrFromString("Security Descr")
	r, _, _ := procNCryptSetProperty.Call(key, uintptr(unsafe.Pointer(prop)), uintptr(unsafe.Pointer(sd)),
		uintptr(sd.Length()), uintptr(securityInfo)|ncryptSilentFlag)
	return status("set the key's security", r)
}

// SetSecurity sets the key's owner and access list (SDDL).
func (k *Key) SetSecurity(sddl string) error { return setSecurity(k.key, sddl) }

// Security is the key's owner and access list.
func (k *Key) Security() (*windows.SECURITY_DESCRIPTOR, error) { return security(k.key) }

func security(key uintptr) (*windows.SECURITY_DESCRIPTOR, error) {
	prop, _ := windows.UTF16PtrFromString("Security Descr")
	var n uint32
	r, _, _ := procNCryptGetProperty.Call(key, uintptr(unsafe.Pointer(prop)), 0, 0, uintptr(unsafe.Pointer(&n)),
		uintptr(securityInfo))
	if err := status("the key's security", r); err != nil {
		return nil, err
	}
	if n == 0 || n > 64<<10 {
		return nil, fmt.Errorf("tpmkey: a security descriptor of %d bytes", n)
	}
	buf := make([]byte, n)
	r, _, _ = procNCryptGetProperty.Call(key, uintptr(unsafe.Pointer(prop)), uintptr(unsafe.Pointer(&buf[0])),
		uintptr(n), uintptr(unsafe.Pointer(&n)), uintptr(securityInfo))
	if err := status("the key's security", r); err != nil {
		return nil, err
	}
	// Through its text, checked as Windows reads it: a descriptor that doesn't convert gives "", which would read back
	// as one with no owner and no access list, an error taken for a key not wmanager's
	text := (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&buf[0])).String()
	if text == "" {
		return nil, errors.New("tpmkey: the key's security descriptor doesn't convert to its text")
	}
	return windows.SecurityDescriptorFromString(text)
}

// Exportable says whether the key's export policy lets its private key out (one made here never does).
func (k *Key) Exportable() (bool, error) {
	policy, err := getDWORD(k.key, "Export Policy")
	return policy != 0, err
}

// getDWORD reads a key's property of four bytes.
// getString reads a key's property that is a text (UTF-16, ended by a zero), of at most 64 characters.
func getString(key uintptr, name string) (string, error) {
	prop, _ := windows.UTF16PtrFromString(name)
	var buf [65]uint16
	var n uint32
	r, _, _ := procNCryptGetProperty.Call(key, uintptr(unsafe.Pointer(prop)), uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)*2), uintptr(unsafe.Pointer(&n)), 0)
	if err := status("the key's "+name, r); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:min(int(n)/2, len(buf))]), nil
}

func getDWORD(key uintptr, name string) (uint32, error) {
	prop, _ := windows.UTF16PtrFromString(name)
	var v, n uint32
	r, _, _ := procNCryptGetProperty.Call(key, uintptr(unsafe.Pointer(prop)), uintptr(unsafe.Pointer(&v)), 4,
		uintptr(unsafe.Pointer(&n)), 0)
	if err := status("the key's "+name, r); err != nil {
		return 0, err
	}
	return v, nil
}

// setDWORD sets a key's property of four bytes, before it is finalized.
func setDWORD(key uintptr, name string, v uint32) error {
	prop, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procNCryptSetProperty.Call(key, uintptr(unsafe.Pointer(prop)), uintptr(unsafe.Pointer(&v)), 4,
		ncryptSilentFlag)
	return status("set the key's "+name, r)
}

// Public is the key's public key.
func (k *Key) Public() *ecdsa.PublicKey { return k.pub }

// SignDigest signs a SHA-256 digest and returns the signature in ASN.1 form, as crypto/ecdsa verifies it.
func (k *Key) SignDigest(digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("tpmkey: digest must be SHA-256")
	}
	var n uint32
	sig := make([]byte, 64)
	r, _, _ := procNCryptSignHash.Call(k.key, 0, uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&sig[0])), uintptr(len(sig)), uintptr(unsafe.Pointer(&n)), ncryptSilentFlag)
	if err := status("sign", r); err != nil {
		return nil, err
	}
	if n != 64 {
		return nil, fmt.Errorf("tpmkey: signature of %d bytes", n)
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
}

// PlatformType is what the provider reports about the TPM (e.g. its version and maker), or "" for the software
// provider.
func (k *Key) PlatformType() string {
	name, _ := windows.UTF16PtrFromString("PCP_PLATFORM_TYPE")
	var n uint32
	buf := make([]uint16, 256)
	r, _, _ := procNCryptGetProperty.Call(k.prov, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)*2), uintptr(unsafe.Pointer(&n)), 0)
	if r != 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n/2])
}

// DeleteNamed deletes the machine key of that name whatever its kind, its public part not read: one that opens as no
// key wmanager asks for (ErrWrongKind). ErrNotFound when there is none.
func DeleteNamed(provider, name string) error {
	prov, err := openProvider(provider)
	if err != nil {
		return err
	}
	defer free(prov)
	kn, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var key uintptr
	r, _, _ := procNCryptOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(kn)), 0,
		ncryptMachineKeyFlag|ncryptSilentFlag)
	if err := status("open key", r); err != nil {
		return err
	}
	r, _, _ = procNCryptDeleteKey.Call(key, 0)
	if r != 0 {
		free(key) // NCryptDeleteKey frees the handle only when it succeeds
	}
	return status("delete key", r)
}

// Delete removes the key from the provider. The Key can't be used after it.
func (k *Key) Delete() error {
	r, _, _ := procNCryptDeleteKey.Call(k.key, 0)
	if r == 0 {
		k.key = 0 // NCryptDeleteKey frees the handle when it succeeds
	}
	k.Close()
	return status("delete key", r)
}

// Close frees the handles.
func (k *Key) Close() {
	free(k.key)
	free(k.prov)
	k.key, k.prov = 0, 0
}

func free(h uintptr) {
	if h != 0 {
		procNCryptFreeObject.Call(h)
	}
}
