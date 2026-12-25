//go:build windows

package main

// Trial F2: the TOTP secrets sealed by the TPM, as trial 20 (branch trial/totp-tpm, tools/trials/tpmseal) sealed one:
// an RSA-2048 machine key made in the TPM (Microsoft Platform Crypto Provider) by the service (SYSTEM), decrypt only,
// never exportable, its access list SYSTEM's only; its public key written beside the secrets, so an administrator
// seals a secret to it (`wm2fa secret`), and only the service opens it, in the TPM, at each check.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tpmKeyName   = "wmanager-trial-2fa"
	tpmProvider  = "Microsoft Platform Crypto Provider"
	tpmKeySDDL   = "O:SYD:P(A;;GA;;;SY)" // SYSTEM's only
	ncMachineKey = 0x20
	ncSilent     = 0x40
	ncPadOAEP    = 0x4
	ncDecrypt    = 0x1
	ncDACL       = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
)

var (
	ncrypt     = windows.NewLazySystemDLL("ncrypt.dll")
	ncOpenProv = ncrypt.NewProc("NCryptOpenStorageProvider")
	ncCreate   = ncrypt.NewProc("NCryptCreatePersistedKey")
	ncOpenKey  = ncrypt.NewProc("NCryptOpenKey")
	ncFinalize = ncrypt.NewProc("NCryptFinalizeKey")
	ncExport   = ncrypt.NewProc("NCryptExportKey")
	ncDecryptP = ncrypt.NewProc("NCryptDecrypt")
	ncSetProp  = ncrypt.NewProc("NCryptSetProperty")
	ncFree     = ncrypt.NewProc("NCryptFreeObject")
)

func publicKeyPath() string { return filepath.Join(dir, "tpm-public.blob") }

func ncErr(op string, r uintptr) error {
	if r != 0 {
		return fmt.Errorf("%s: 0x%08X", op, uint32(r))
	}
	return nil
}

func u16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

// tpmKey opens the service's key, making it when there is none, and writes its public key for `wm2fa secret`.
func tpmKey() (prov, key uintptr, err error) {
	if r, _, _ := ncOpenProv.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(u16(tpmProvider))), 0); r != 0 {
		return 0, 0, ncErr("open the TPM's provider", r)
	}
	r, _, _ := ncOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(u16(tpmKeyName))), 0,
		ncMachineKey|ncSilent)
	if r != 0 {
		if r, _, _ = ncCreate.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(u16("RSA"))),
			uintptr(unsafe.Pointer(u16(tpmKeyName))), 0, ncMachineKey); r != 0 {
			return prov, 0, ncErr("make the key", r)
		}
		for _, p := range []struct {
			name string
			v    uint32
		}{{"Length", 2048}, {"Key Usage", ncDecrypt}} {
			v := p.v
			if r, _, _ = ncSetProp.Call(key, uintptr(unsafe.Pointer(u16(p.name))), uintptr(unsafe.Pointer(&v)), 4,
				ncSilent); r != 0 {
				return prov, key, ncErr("set "+p.name, r)
			}
		}
		sd, err := windows.SecurityDescriptorFromString(tpmKeySDDL)
		if err != nil {
			return prov, key, err
		}
		if r, _, _ = ncSetProp.Call(key, uintptr(unsafe.Pointer(u16("Security Descr"))), uintptr(unsafe.Pointer(sd)),
			uintptr(sd.Length()), uintptr(ncDACL)|ncSilent); r != 0 {
			return prov, key, ncErr("set the key's access list", r)
		}
		if r, _, _ = ncFinalize.Call(key, ncSilent); r != 0 {
			return prov, key, ncErr("finalize the key", r)
		}
	}
	var n uint32
	typ := u16("RSAPUBLICBLOB")
	if r, _, _ = ncExport.Call(key, 0, uintptr(unsafe.Pointer(typ)), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0); r != 0 {
		return prov, key, ncErr("size the public key", r)
	}
	b := make([]byte, n)
	if r, _, _ = ncExport.Call(key, 0, uintptr(unsafe.Pointer(typ)), 0, uintptr(unsafe.Pointer(&b[0])), uintptr(n),
		uintptr(unsafe.Pointer(&n)), 0); r != 0 {
		return prov, key, ncErr("export the public key", r)
	}
	return prov, key, os.WriteFile(publicKeyPath(), b[:n], 0o600)
}

// seal encrypts a secret to the TPM key's public key (BCRYPT_RSAKEY_BLOB: magic, bits, exponent and modulus sizes,
// then both big-endian), OAEP with SHA-256.
func seal(secret []byte) ([]byte, error) {
	b, err := os.ReadFile(publicKeyPath())
	if err != nil {
		return nil, errors.New("no public key of the TPM's yet: is the service running?")
	}
	if len(b) < 24 {
		return nil, errors.New("the public key is too short")
	}
	e, m := binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:])
	if uint64(len(b)) < 24+uint64(e)+uint64(m) {
		return nil, errors.New("the public key is cut off")
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(b[24+e : 24+e+m]),
		E: int(new(big.Int).SetBytes(b[24 : 24+e]).Int64())}
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, secret, nil)
}

type oaepInfo struct {
	alg     *uint16
	label   *byte
	cbLabel uint32
}

// unseal decrypts a sealed secret in the TPM.
func unseal(key uintptr, sealed []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, errors.New("empty")
	}
	info := oaepInfo{alg: u16("SHA256")}
	out := make([]byte, 512)
	var n uint32
	r, _, _ := ncDecryptP.Call(key, uintptr(unsafe.Pointer(&sealed[0])), uintptr(len(sealed)),
		uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&n)),
		ncPadOAEP|ncSilent)
	if r != 0 {
		return nil, ncErr("decrypt in the TPM", r)
	}
	return out[:n], nil
}

func freeObject(h uintptr) {
	if h != 0 {
		ncFree.Call(h)
	}
}
