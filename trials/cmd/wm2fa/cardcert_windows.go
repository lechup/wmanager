//go:build windows

package main

// Trial F8 on the machine (pki.go): `wm2fa piv-put-cert <SID> <cert>` writes a certificate onto the card for the key
// piv-enroll made (the PIN on standard input), as a company's PKI would have; `wm2fa piv-cert-trust <CA> <list>` keeps
// the company's CA and revocation list; `wm2fa piv-cert-account <SID> <UPN>` makes the account's factor the card's
// certificate for that UPN. At a sign-in the service reads every certificate on the card, takes the first the CA
// issued to the UPN and not revoked, and has the card sign a challenge with that certificate's key, the PIN given once.

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ncCertProp    = "SmartCardKeyCertificate" // NCRYPT_CERTIFICATE_PROPERTY
	nteNoMoreItem = 0x8009002A
)

var (
	ncGetProp  = ncrypt.NewProc("NCryptGetProperty")
	ncEnumKeys = ncrypt.NewProc("NCryptEnumKeys")
	ncFreeBuf  = ncrypt.NewProc("NCryptFreeBuffer")
)

// ncKeyName is NCryptKeyName.
type ncKeyName struct {
	name, alg *uint16
	keySpec   uint32
	flags     uint32
}

func certDir() string { return filepath.Join(dir, "cert") }

func pivPutCert(sid, certPath string) {
	der, err := os.ReadFile(certPath)
	check(err)
	if _, err := x509.ParseCertificate(der); err != nil {
		fail("not a certificate: " + err.Error())
	}
	name, err := os.ReadFile(filepath.Join(pivDir(), sid+".name"))
	if err != nil {
		fail("no key made on the card for " + sid + " (piv-enroll first)")
	}
	pin, err := readLine()
	check(err)
	var prov, key uintptr
	if r, _, _ := ncOpenProv.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(u16(scProvider))), 0); r != 0 {
		fail(ncErr("open the smart card's provider", r).Error())
	}
	defer freeObject(prov)
	if r, _, _ := ncOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(u16(string(name)))), 0,
		ncSilent); r != 0 {
		fail(ncErr("open the key on the card", r).Error())
	}
	defer freeObject(key)
	check(setPIN(key, pin))
	if r, _, _ := ncSetProp.Call(key, uintptr(unsafe.Pointer(u16(ncCertProp))), uintptr(unsafe.Pointer(&der[0])),
		uintptr(len(der)), ncSilent); r != 0 {
		fail(ncErr("write the certificate onto the card", r).Error())
	}
	fmt.Printf("the certificate (%d bytes) written onto the card with the key %s\n", len(der), name)
}

func pivCertTrust(caPath, crlPath string) {
	ca, err := os.ReadFile(caPath)
	check(err)
	crl, err := os.ReadFile(crlPath)
	check(err)
	if _, err := parseTrust(ca, crl); err != nil {
		fail(err.Error())
	}
	makeDir()
	check(os.WriteFile(filepath.Join(certDir(), "ca.der"), ca, 0o600))
	check(os.WriteFile(filepath.Join(certDir(), "crl.der"), crl, 0o600))
	fmt.Println("the company's CA and revocation list kept")
}

func pivCertAccount(sid, upn string) {
	if _, err := windows.StringToSid(sid); err != nil {
		fail("not a SID")
	}
	if !strings.Contains(upn, "@") {
		fail("not a UPN")
	}
	makeDir()
	check(os.WriteFile(filepath.Join(certDir(), sid+".upn"), []byte(upn), 0o600))
	fmt.Printf("%s signs in with a card's certificate for %s\n", sid, upn)
}

// cardCerts reads the certificates the card holds with its keys: the key's name and spec, and the certificate.
type cardCert struct {
	name    string
	keySpec uint32
	cert    *x509.Certificate
}

func cardCerts(prov uintptr) ([]cardCert, error) {
	var out []cardCert
	var state uintptr
	defer func() {
		if state != 0 {
			ncFreeBuf.Call(state)
		}
	}()
	for {
		var kn *ncKeyName
		r, _, _ := ncEnumKeys.Call(prov, 0, uintptr(unsafe.Pointer(&kn)), uintptr(unsafe.Pointer(&state)), ncSilent)
		if uint32(r) == nteNoMoreItem {
			return out, nil
		}
		if r != 0 {
			return out, ncErr("list the card's keys", r)
		}
		name, spec := windows.UTF16PtrToString(kn.name), kn.keySpec
		ncFreeBuf.Call(uintptr(unsafe.Pointer(kn)))
		var key uintptr
		if r, _, _ := ncOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(u16(name))),
			uintptr(spec), ncSilent); r != 0 {
			continue
		}
		der, err := getProp(key, ncCertProp)
		freeObject(key)
		if err != nil {
			continue // a key with no certificate
		}
		if c, err := x509.ParseCertificate(der); err == nil {
			out = append(out, cardCert{name, spec, c})
		}
	}
}

func getProp(h uintptr, prop string) ([]byte, error) {
	var n uint32
	if r, _, _ := ncGetProp.Call(h, uintptr(unsafe.Pointer(u16(prop))), 0, 0, uintptr(unsafe.Pointer(&n)),
		ncSilent); r != 0 {
		return nil, ncErr("size "+prop, r)
	}
	if n == 0 || n > 1<<16 {
		return nil, errors.New(prop + ": no value")
	}
	b := make([]byte, n)
	if r, _, _ := ncGetProp.Call(h, uintptr(unsafe.Pointer(u16(prop))), uintptr(unsafe.Pointer(&b[0])), uintptr(n),
		uintptr(unsafe.Pointer(&n)), ncSilent); r != 0 {
		return nil, ncErr("read "+prop, r)
	}
	return b[:n], nil
}

// certCheck: the card's certificate for the account's UPN, checked against the company's CA and list, then the card's
// signature with its key, the PIN given once (a real card blocks after a few wrong ones).
func certCheck(sid, pin string) (string, error) {
	upn, err := os.ReadFile(filepath.Join(certDir(), sid+".upn"))
	if err != nil {
		return "no unknown-account", nil
	}
	caDER, err1 := os.ReadFile(filepath.Join(certDir(), "ca.der"))
	crlDER, err2 := os.ReadFile(filepath.Join(certDir(), "crl.der"))
	if err1 != nil || err2 != nil {
		return "no trust", errors.Join(err1, err2)
	}
	trust, err := parseTrust(caDER, crlDER)
	if err != nil {
		return "no trust", err
	}
	var prov uintptr
	if r, _, _ := ncOpenProv.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(u16(scProvider))), 0); r != 0 {
		return "no card", ncErr("open the smart card's provider", r)
	}
	defer freeObject(prov)
	certs, err := cardCerts(prov)
	if len(certs) == 0 {
		return "no card", fmt.Errorf("no certificate on the card (%v)", err)
	}
	why, now := "", time.Now()
	for _, c := range certs {
		reason := checkCardCert(c.cert, trust, string(upn), now)
		if reason != "" {
			if why == "" {
				why = fmt.Sprintf("%s (serial %s)", reason, c.cert.SerialNumber)
			}
			continue
		}
		var key uintptr
		if r, _, _ := ncOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(u16(c.name))),
			uintptr(c.keySpec), ncSilent); r != 0 {
			return "no card", ncErr("open the key on the card", r)
		}
		defer freeObject(key)
		answer, err := cardSign(key, pin, c.cert.PublicKey.(*rsa.PublicKey))
		if err == nil {
			err = fmt.Errorf("serial %s, %s", c.cert.SerialNumber, c.cert.Subject.CommonName)
		}
		return answer, err
	}
	return "no " + strings.Fields(why)[0], errors.New(why)
}
