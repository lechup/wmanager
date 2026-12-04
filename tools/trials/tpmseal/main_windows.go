// Trial 4 of v2 (docs/v2.md, "Trials first"): a TOTP secret sealed by the TPM, readable by the agent (SYSTEM) only.
// An RSA-2048 machine key made in the TPM (Microsoft Platform Crypto Provider), decrypt only, never exportable, its
// access list SYSTEM's only; the secret encrypted to its public key (OAEP, SHA-256) into a file; read back only by
// the TPM's decryption. Run as SYSTEM (a scheduled task) and as an administrator, to see who can read it.
//
//	tpmseal seal <file>     make the key (again) and seal a new random secret into <file>
//	tpmseal unseal <file>   decrypt <file> in the TPM, print the TOTP code of now and the secret's SHA-256
//	tpmseal info            the key's provider, export policy, usage and access list
//	tpmseal delete          delete the key
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	keyName      = "wmanager-trial-totp"
	provider     = "Microsoft Platform Crypto Provider"
	sddl         = "O:SYD:P(A;;GA;;;SY)" // SYSTEM's only
	machineKey   = 0x20
	overwriteKey = 0x80
	silent       = 0x40
	padOAEP      = 0x4
	allowDecrypt = 0x1
	daclInfo     = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
)

var (
	ncrypt      = windows.NewLazySystemDLL("ncrypt.dll")
	pOpenProv   = ncrypt.NewProc("NCryptOpenStorageProvider")
	pCreate     = ncrypt.NewProc("NCryptCreatePersistedKey")
	pOpenKey    = ncrypt.NewProc("NCryptOpenKey")
	pFinalize   = ncrypt.NewProc("NCryptFinalizeKey")
	pExport     = ncrypt.NewProc("NCryptExportKey")
	pDecrypt    = ncrypt.NewProc("NCryptDecrypt")
	pDelete     = ncrypt.NewProc("NCryptDeleteKey")
	pSetProp    = ncrypt.NewProc("NCryptSetProperty")
	pGetProp    = ncrypt.NewProc("NCryptGetProperty")
	pFreeObject = ncrypt.NewProc("NCryptFreeObject")
)

func check(op string, r uintptr) {
	if r != 0 {
		fmt.Printf("FAIL  %s: 0x%08X\n", op, uint32(r))
		os.Exit(1)
	}
}

func u16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

func openProvider() uintptr {
	var h uintptr
	check("open the TPM's provider", first(pOpenProv.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(u16(provider))), 0)))
	return h
}

func first(r uintptr, _ uintptr, _ error) uintptr { return r }

func openKey(prov uintptr) uintptr {
	var k uintptr
	check("open the key", first(pOpenKey.Call(prov, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(u16(keyName))), 0, machineKey|silent)))
	return k
}

func setDWORD(k uintptr, name string, v uint32) {
	check("set "+name, first(pSetProp.Call(k, uintptr(unsafe.Pointer(u16(name))), uintptr(unsafe.Pointer(&v)), 4, silent)))
}

func getProp(k uintptr, name string, flags uintptr) []byte {
	var n uint32
	r := first(pGetProp.Call(k, uintptr(unsafe.Pointer(u16(name))), 0, 0, uintptr(unsafe.Pointer(&n)), flags|silent))
	if r != 0 {
		return nil
	}
	buf := make([]byte, n)
	r = first(pGetProp.Call(k, uintptr(unsafe.Pointer(u16(name))), uintptr(unsafe.Pointer(&buf[0])), uintptr(n), uintptr(unsafe.Pointer(&n)), flags|silent))
	if r != 0 {
		return nil
	}
	return buf[:n]
}

// publicKey reads BCRYPT_RSAKEY_BLOB: magic, bit length, exponent and modulus sizes, then both big-endian.
func publicKey(k uintptr) *rsa.PublicKey {
	var n uint32
	typ := u16("RSAPUBLICBLOB")
	check("size the public key", first(pExport.Call(k, 0, uintptr(unsafe.Pointer(typ)), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0)))
	b := make([]byte, n)
	check("export the public key", first(pExport.Call(k, 0, uintptr(unsafe.Pointer(typ)), 0, uintptr(unsafe.Pointer(&b[0])), uintptr(n), uintptr(unsafe.Pointer(&n)), 0)))
	e, m := binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:])
	exp := new(big.Int).SetBytes(b[24 : 24+e])
	return &rsa.PublicKey{N: new(big.Int).SetBytes(b[24+e : 24+e+m]), E: int(exp.Int64())}
}

type oaepInfo struct {
	alg     *uint16
	label   *byte
	cbLabel uint32
}

func decrypt(k uintptr, in []byte) ([]byte, uintptr) {
	info := oaepInfo{alg: u16("SHA256")}
	out := make([]byte, 512)
	var n uint32
	r := first(pDecrypt.Call(k, uintptr(unsafe.Pointer(&in[0])), uintptr(len(in)), uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&n)), padOAEP|silent))
	return out[:n], r
}

// totp is RFC 6238's code: HMAC-SHA1, 30 seconds, 6 digits.
func totp(secret []byte, t time.Time) string {
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], uint64(t.Unix()/30))
	h := hmac.New(sha1.New, secret)
	h.Write(c[:])
	s := h.Sum(nil)
	o := s[len(s)-1] & 0xf
	v := binary.BigEndian.Uint32(s[o:]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

func whoami() string {
	t := windows.GetCurrentProcessToken()
	u, err := t.GetTokenUser()
	if err != nil {
		return "?"
	}
	a, d, _, _ := u.User.Sid.LookupAccount("")
	return d + `\` + a + fmt.Sprintf(" (elevated: %v)", t.IsElevated())
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: tpmseal seal|unseal <file> | info | delete")
		os.Exit(2)
	}
	fmt.Printf("as    %s\n", whoami())
	prov := openProvider()
	switch os.Args[1] {
	case "seal":
		var k uintptr
		check("make the key", first(pCreate.Call(prov, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(u16("RSA"))),
			uintptr(unsafe.Pointer(u16(keyName))), 0, machineKey|overwriteKey)))
		setDWORD(k, "Length", 2048)
		setDWORD(k, "Key Usage", allowDecrypt)
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			panic(err)
		}
		check("set the access list", first(pSetProp.Call(k, uintptr(unsafe.Pointer(u16("Security Descr"))),
			uintptr(unsafe.Pointer(sd)), uintptr(sd.Length()), uintptr(daclInfo)|silent)))
		check("finalize the key", first(pFinalize.Call(k, silent)))
		secret := make([]byte, 20)
		rand.Read(secret)
		sealed, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, publicKey(k), secret, nil)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(os.Args[2], sealed, 0o600); err != nil {
			panic(err)
		}
		fmt.Printf("ok    sealed %d bytes into %s; secret sha256 %x; code now %s\n", len(sealed), os.Args[2], sha256.Sum256(secret), totp(secret, time.Now()))
	case "unseal":
		sealed, err := os.ReadFile(os.Args[2])
		if err != nil {
			panic(err)
		}
		k := openKey(prov)
		secret, r := decrypt(k, sealed)
		check("decrypt in the TPM", r)
		fmt.Printf("ok    unsealed: secret sha256 %x; code now %s\n", sha256.Sum256(secret), totp(secret, time.Now()))
	case "info":
		k := openKey(prov)
		ep := getProp(k, "Export Policy", 0)
		ku := getProp(k, "Key Usage", 0)
		fmt.Printf("ok    provider %q, export policy %v, key usage %v\n", provider, ep, ku)
		if b := getProp(k, "Security Descr", uintptr(daclInfo)); b != nil {
			sd := (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&b[0]))
			fmt.Printf("ok    access list %s\n", sd.String())
		}
		var n uint32
		typ := u16("RSAPRIVATEBLOB")
		r := first(pExport.Call(k, 0, uintptr(unsafe.Pointer(typ)), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0))
		fmt.Printf("ok    private key export: 0x%08X (non-zero: refused)\n", uint32(r))
	case "delete":
		k := openKey(prov)
		check("delete the key", first(pDelete.Call(k, 0)))
		fmt.Println("ok    deleted")
	}
	pFreeObject.Call(prov)
}
