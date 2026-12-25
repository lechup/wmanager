//go:build windows

package main

// Trial F4: a smart card's key as the second factor, on a TPM virtual smart card (tpmvscmgr) where no card is at hand.
// `wm2fa piv-enroll <SID>` makes an RSA-2048 key on the card (the card's PIN on standard input) and keeps its public
// key and its container's name for the account; at a sign-in the code field holds the card's PIN, and the service
// (SYSTEM) has the card sign a random challenge with it and checks the signature against the public key kept. It shows
// whether a service reaches the card at the sign-in, and what a wrong PIN or a missing card gives.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	scProvider = "Microsoft Smart Card Key Storage Provider"
	ncPadPKCS1 = 0x2
)

var ncSignHash = ncrypt.NewProc("NCryptSignHash")

func pivDir() string { return filepath.Join(dir, "piv") }

func setPIN(key uintptr, pin string) error {
	p, err := windows.UTF16FromString(pin)
	if err != nil {
		return err
	}
	defer clear(p)
	r, _, _ := ncSetProp.Call(key, uintptr(unsafe.Pointer(u16("SmartCardPin"))), uintptr(unsafe.Pointer(&p[0])),
		uintptr(len(p)*2), ncSilent)
	return ncErr("give the PIN", r)
}

func exportPublic(key uintptr) ([]byte, error) {
	var n uint32
	typ := u16("RSAPUBLICBLOB")
	if r, _, _ := ncExport.Call(key, 0, uintptr(unsafe.Pointer(typ)), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0); r != 0 {
		return nil, ncErr("size the public key", r)
	}
	b := make([]byte, n)
	if r, _, _ := ncExport.Call(key, 0, uintptr(unsafe.Pointer(typ)), 0, uintptr(unsafe.Pointer(&b[0])), uintptr(n),
		uintptr(unsafe.Pointer(&n)), 0); r != 0 {
		return nil, ncErr("export the public key", r)
	}
	return b[:n], nil
}

// rsaFromBlob reads BCRYPT_RSAKEY_BLOB: magic, bits, exponent and modulus sizes, then both big-endian.
func rsaFromBlob(b []byte) (*rsa.PublicKey, error) {
	if len(b) < 24 {
		return nil, errors.New("the public key is too short")
	}
	e, m := binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:])
	if uint64(len(b)) < 24+uint64(e)+uint64(m) {
		return nil, errors.New("the public key is cut off")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(b[24+e : 24+e+m]),
		E: int(new(big.Int).SetBytes(b[24 : 24+e]).Int64())}, nil
}

func pivEnroll(sid string) {
	if _, err := windows.StringToSid(sid); err != nil {
		fail("not a SID")
	}
	makeDir()
	pin, err := readLine()
	check(err)
	var prov, key uintptr
	if r, _, _ := ncOpenProv.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(u16(scProvider))), 0); r != 0 {
		fail(ncErr("open the smart card's provider", r).Error())
	}
	defer freeObject(prov)
	name := "wmtrial-" + sid[strings.LastIndex(sid, "-")+1:]
	if r, _, _ := ncCreate.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(u16("RSA"))),
		uintptr(unsafe.Pointer(u16(name))), 0, 0); r != 0 {
		fail(ncErr("make the key on the card", r).Error())
	}
	defer freeObject(key)
	length := uint32(2048)
	if r, _, _ := ncSetProp.Call(key, uintptr(unsafe.Pointer(u16("Length"))), uintptr(unsafe.Pointer(&length)), 4,
		ncSilent); r != 0 {
		fail(ncErr("set the length", r).Error())
	}
	check(setPIN(key, pin))
	if r, _, _ := ncFinalize.Call(key, ncSilent); r != 0 {
		fail(ncErr("finalize the key on the card", r).Error())
	}
	pub, err := exportPublic(key)
	check(err)
	check(os.WriteFile(filepath.Join(pivDir(), sid+".pub"), pub, 0o600))
	check(os.WriteFile(filepath.Join(pivDir(), sid+".name"), []byte(name), 0o600))
	fmt.Printf("a key made on the card for %s (container %s), its public key kept (%d bytes)\n", sid, name, len(pub))
}

// pivCheck has the card sign a random challenge with the account's key, the PIN given, and checks the signature.
func pivCheck(sid, pin string) (string, error) {
	pubBlob, err := os.ReadFile(filepath.Join(pivDir(), sid+".pub"))
	if err != nil {
		return "no unknown-account", nil
	}
	name, err := os.ReadFile(filepath.Join(pivDir(), sid+".name"))
	if err != nil {
		return "no unknown-account", nil
	}
	pub, err := rsaFromBlob(pubBlob)
	if err != nil {
		return "no bad-key", err
	}
	var prov, key uintptr
	if r, _, _ := ncOpenProv.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(u16(scProvider))), 0); r != 0 {
		return "no card", ncErr("open the smart card's provider", r)
	}
	defer freeObject(prov)
	if r, _, _ := ncOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(u16(string(name)))), 0,
		ncSilent); r != 0 {
		return "no card", ncErr("open the key on the card", r)
	}
	defer freeObject(key)
	if err := setPIN(key, pin); err != nil {
		return "no pin", err
	}
	challenge := make([]byte, 32)
	rand.Read(challenge)
	sum := sha256.Sum256(challenge)
	info := struct{ alg *uint16 }{u16("SHA256")}
	sig := make([]byte, 512)
	var n uint32
	r, _, _ := ncSignHash.Call(key, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&sum[0])), 32,
		uintptr(unsafe.Pointer(&sig[0])), uintptr(len(sig)), uintptr(unsafe.Pointer(&n)), ncPadPKCS1|ncSilent)
	if r != 0 {
		return "no pin", ncErr("sign on the card", r)
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig[:n]); err != nil {
		return "no wrong-card", err
	}
	return "ok", nil
}

func readLine() (string, error) {
	buf := make([]byte, 256)
	n, _ := os.Stdin.Read(buf)
	s := strings.TrimSpace(string(buf[:n]))
	clear(buf)
	if s == "" {
		return "", errors.New("nothing on standard input")
	}
	return s, nil
}
