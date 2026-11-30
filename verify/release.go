package verify

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// A release of wmanager (stage 6, docs/releases.md): its files' SHA-256 in SHA256SUMS, which the release key signs in
// SHA256SUMS.sig (decided 2026-11-30): a raw signature of SHA256SUMS's SHA-256, with the key of the release
// certificate (the one that signs the exe files with Authenticode): ECDSA (ASN.1) or RSA (PKCS #1 v1.5). A company's
// state names the release certificate it trusts by its SHA-256 (State.Release), so the release key alone reaches no
// computer.

// MaxSums is the largest SHA256SUMS a release may have.
const MaxSums = 64 << 10

// ErrRelease is a release whose sums, signature or certificate don't check.
var ErrRelease = errors.New("verify: not a release signed with this certificate")

// releaseFile is a file's name in a release: one name, no folder.
var releaseFile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$`)

// CertHash is the SHA-256 of a certificate (DER), in hex: how a state names the release certificate.
func CertHash(certDER []byte) string {
	h := sha256.Sum256(certDER)
	return hex.EncodeToString(h[:])
}

// VerifyRelease checks SHA256SUMS against its signature with the release certificate's key, and gives the release's
// files by name with their SHA-256 (hex). The certificate is trusted for being the one the state names (its hash),
// not for who issued it.
func VerifyRelease(sums, sig, certDER []byte) (map[string]string, error) {
	if len(sums) == 0 || len(sums) > MaxSums {
		return nil, fmt.Errorf("%w: SHA256SUMS of 1 byte to %d", ErrRelease, MaxSums)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("%w: the certificate: %w", ErrRelease, err)
	}
	digest := sha256.Sum256(sums)
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return nil, fmt.Errorf("%w: the signature doesn't check", ErrRelease)
		}
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return nil, fmt.Errorf("%w: an RSA key of fewer than 2048 bits", ErrRelease)
		}
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) != nil {
			return nil, fmt.Errorf("%w: the signature doesn't check", ErrRelease)
		}
	default:
		return nil, fmt.Errorf("%w: a key neither ECDSA nor RSA", ErrRelease)
	}
	return ParseSums(sums)
}

// ParseSums reads SHA256SUMS as sha256sum writes it ("<hex>  <name>", or "<hex> *<name>"): each file once, a name of
// its own (no folder), lowercase hex.
func ParseSums(sums []byte) (map[string]string, error) {
	files := map[string]string{}
	for i, line := range strings.Split(strings.TrimSuffix(string(bytes.ReplaceAll(sums, []byte("\r\n"), []byte("\n"))), "\n"), "\n") {
		hash, name, ok := strings.Cut(line, " ")
		name = strings.TrimPrefix(strings.TrimPrefix(name, " "), "*")
		if !ok || !hex64.MatchString(hash) || !releaseFile.MatchString(name) {
			return nil, fmt.Errorf("%w: SHA256SUMS line %d isn't \"<sha256>  <name>\"", ErrRelease, i+1)
		}
		if _, dup := files[name]; dup {
			return nil, fmt.Errorf("%w: SHA256SUMS names %s twice", ErrRelease, name)
		}
		files[name] = hash
	}
	return files, nil
}
