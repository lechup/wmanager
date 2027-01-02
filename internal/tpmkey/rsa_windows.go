package tpmkey

import (
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The sealing keys (v1.5, part 45a; docs/agent.md, "The sealing keys"): a machine key for decryption alone,
// RSA-2048 with OAEP and SHA-256, as trial 20 made and used it in the TPM. Secrets are sealed to its public key
// elsewhere and opened only by it.

// RSABits is a sealing key's size.
const RSABits = 2048

const (
	ncryptAllowDecryptFlag = 0x1
	ncryptPadOAEPFlag      = 0x4
	bcryptRSAPublicMagic   = 0x31415352 // "RSA1"
)

var procNCryptDecrypt = ncrypt.NewProc("NCryptDecrypt")

// RSAKey is a machine key in an NCrypt provider that decrypts only.
type RSAKey struct {
	prov, key uintptr
	Provider  string
	pub       *rsa.PublicKey
}

// CreateRSA makes a new RSA-2048 machine key of that name in the provider, for decryption alone, its security (SDDL)
// set before it is finalized. It refuses when the name is taken; a key store that can't set the security refuses
// too (ErrNotSupported): a sealing key's is SYSTEM's alone.
func CreateRSA(provider, name, sddl string) (*RSAKey, error) {
	return createRSA(provider, name, 0, sddl)
}

// The key usages of NCrypt besides decryption: a sealing key has none of them.
const ncryptAllowSigningFlag, ncryptAllowKeyAgreementFlag = 0x2, 0x4

// ncryptPCPEncryptionKey is NCRYPT_PCP_ENCRYPTION_KEY, of the TPM's provider's PCP_KEY_USAGE_POLICY.
const ncryptPCPEncryptionKey = 0x2

func createRSA(provider, name string, flags uintptr, sddl string) (*RSAKey, error) {
	prov, err := openProvider(provider)
	if err != nil {
		return nil, err
	}
	alg, _ := windows.UTF16PtrFromString("RSA")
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
	fail := func(err error) (*RSAKey, error) {
		free(key)
		free(prov)
		return nil, err
	}
	if err := setDWORD(key, "Length", RSABits); err != nil {
		return fail(err)
	}
	if err := setDWORD(key, "Key Usage", ncryptAllowDecryptFlag); err != nil {
		return fail(err)
	}
	// The TPM's provider takes its own usage, else makes a key that signs and decrypts (trial 72: "Key Usage" read
	// back 0x3): an encryption key, the TPM's object for decryption alone
	if provider == PlatformProvider {
		if err := setDWORD(key, "PCP_KEY_USAGE_POLICY", ncryptPCPEncryptionKey); err != nil {
			return fail(err)
		}
	}
	if sddl != "" {
		if err := setSecurity(key, sddl); err != nil {
			return fail(err)
		}
	}
	r, _, _ = procNCryptFinalizeKey.Call(key, ncryptSilentFlag) // not exportable: the default
	if err := status("finalize key", r); err != nil {
		return fail(err)
	}
	return loadRSA(prov, key, provider)
}

// OpenRSA opens an existing RSA machine key.
func OpenRSA(provider, name string) (*RSAKey, error) {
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
	return loadRSA(prov, key, provider)
}

// loadRSA reads the key's public key: BCRYPT_RSAKEY_BLOB (magic, bit length, the exponent's and the modulus's sizes,
// two primes' sizes, all little-endian; then the exponent and the modulus, big-endian). A key of another kind, size
// or exponent is refused (ErrWrongKind).
func loadRSA(prov, key uintptr, provider string) (*RSAKey, error) {
	k := &RSAKey{prov: prov, key: key, Provider: provider}
	// Its kind first, as the key store names it: the TPM's refuses an ECDSA key's export as RSA as not supported
	// (trial 72), the software one's as of a bad type
	group, err := getString(key, "Algorithm Group")
	if err == nil && group != "RSA" {
		err = fmt.Errorf("%w: a key of the group %.40q", ErrWrongKind, group)
	}
	if err != nil {
		k.Close()
		return nil, err
	}
	blob, err := exportPublic(key, "RSAPUBLICBLOB")
	if errors.Is(err, errBadType) { // the store's word that the key isn't RSA
		err = fmt.Errorf("%w: %v", ErrWrongKind, err)
	}
	if err != nil {
		k.Close()
		return nil, err
	}
	if len(blob) < 24 || binary.LittleEndian.Uint32(blob) != bcryptRSAPublicMagic ||
		binary.LittleEndian.Uint32(blob[4:]) != RSABits {
		k.Close()
		return nil, fmt.Errorf("%w: not an RSA-%d public key blob (%d bytes)", ErrWrongKind, RSABits, len(blob))
	}
	e, m := int(binary.LittleEndian.Uint32(blob[8:])), int(binary.LittleEndian.Uint32(blob[12:]))
	if e < 1 || e > 8 || m != RSABits/8 || len(blob) != 24+e+m {
		k.Close()
		return nil, fmt.Errorf("%w: an RSA public key blob of sizes %d, %d in %d bytes", ErrWrongKind, e, m, len(blob))
	}
	exp := new(big.Int).SetBytes(blob[24 : 24+e])
	if !exp.IsInt64() || exp.Int64() != 65537 {
		k.Close()
		return nil, fmt.Errorf("%w: an RSA key's exponent %v, not 65537", ErrWrongKind, exp)
	}
	k.pub = &rsa.PublicKey{N: new(big.Int).SetBytes(blob[24+e:]), E: 65537}
	return k, nil
}

// Public is the key's public key.
func (k *RSAKey) Public() *rsa.PublicKey { return k.pub }

// Decrypt decrypts what was encrypted to the key with RSA-OAEP and SHA-256, no label.
func (k *RSAKey) Decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != RSABits/8 {
		return nil, errors.New("tpmkey: a ciphertext not of the key's size")
	}
	alg, _ := windows.UTF16PtrFromString("SHA256")
	info := struct { // BCRYPT_OAEP_PADDING_INFO
		alg     *uint16
		label   *byte
		cbLabel uint32
	}{alg: alg}
	out := make([]byte, RSABits/8)
	var n uint32
	r, _, _ := procNCryptDecrypt.Call(k.key, uintptr(unsafe.Pointer(&ciphertext[0])), uintptr(len(ciphertext)),
		uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&n)),
		ncryptPadOAEPFlag|ncryptSilentFlag)
	if err := status("decrypt", r); err != nil {
		return nil, err
	}
	return out[:n], nil
}

// Security is the key's owner and access list.
func (k *RSAKey) Security() (*windows.SECURITY_DESCRIPTOR, error) { return security(k.key) }

// Exportable says whether the key's export policy lets its private key out.
func (k *RSAKey) Exportable() (bool, error) {
	policy, err := getDWORD(k.key, "Export Policy")
	return policy != 0, err
}

// Usage is the key's usage as the store reads it (NCRYPT_ALLOW_*).
func (k *RSAKey) Usage() (uint32, error) { return getDWORD(k.key, "Key Usage") }

// DecryptOnly says whether the key's usage allows decryption and neither signing nor key agreement (other bits a
// store may report, such as the TPM's, don't matter).
func (k *RSAKey) DecryptOnly() (bool, error) {
	usage, err := getDWORD(k.key, "Key Usage")
	return usage&ncryptAllowDecryptFlag != 0 && usage&(ncryptAllowSigningFlag|ncryptAllowKeyAgreementFlag) == 0, err
}

// Delete removes the key from the provider. The key can't be used after it.
func (k *RSAKey) Delete() error {
	r, _, _ := procNCryptDeleteKey.Call(k.key, 0)
	if r == 0 {
		k.key = 0 // NCryptDeleteKey frees the handle when it succeeds
	}
	k.Close()
	return status("delete key", r)
}

// Close frees the handles.
func (k *RSAKey) Close() {
	free(k.key)
	free(k.prov)
	k.key, k.prov = 0, 0
}
