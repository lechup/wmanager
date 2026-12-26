package main

// Trial F8: a card's own certificate, from a company's PKI, as the second factor, checked offline. The service holds
// the company's CA certificate and its last revocation list (in the design both come from the signed state) and the
// account's UPN; at a sign-in it reads the certificates on the card, takes the one the CA issued to that UPN, not
// expired and not revoked, and has the card sign a challenge with its key, the PIN in the code field. The test CA's
// side (a CA made, a certificate issued for a card's public key, a revocation list) runs on the host (main_other.go).

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
	"strings"
	"time"
)

var (
	oidSAN          = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidUPN          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	oidSmartCardEKU = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
)

// rsaFromBlob reads BCRYPT_RSAKEY_BLOB: magic, bits, exponent and modulus sizes, then both big-endian.
func rsaFromBlob(b []byte) (*rsa.PublicKey, error) {
	if len(b) < 24 {
		return nil, errors.New("the public key is too short")
	}
	e, m := binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:])
	if uint64(len(b)) < 24+uint64(e)+uint64(m) || e > 8 {
		return nil, errors.New("the public key is cut off")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(b[24+e : 24+e+m]),
		E: int(new(big.Int).SetBytes(b[24 : 24+e]).Int64())}, nil
}

// otherName is a GeneralName's otherName: its type and, in [0] EXPLICIT, its value.
type otherName struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue
}

// upns gives the UPNs in a certificate's subject alternative names (otherName 1.3.6.1.4.1.311.20.2.3, which Go's
// x509 leaves unparsed).
func upns(c *x509.Certificate) []string {
	var out []string
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(oidSAN) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &names); err != nil {
			return nil
		}
		for _, n := range names {
			if n.Class != asn1.ClassContextSpecific || n.Tag != 0 {
				continue
			}
			var other otherName
			if _, err := asn1.UnmarshalWithParams(n.FullBytes, &other, "tag:0"); err != nil || !other.ID.Equal(oidUPN) ||
				other.Value.Class != asn1.ClassContextSpecific || other.Value.Tag != 0 {
				continue
			}
			var s string
			if _, err := asn1.UnmarshalWithParams(other.Value.Bytes, &s, "utf8"); err == nil {
				out = append(out, s)
			}
		}
	}
	return out
}

// cardTrust is what the service holds for the company: its CA and the revocation list it last got.
type cardTrust struct {
	ca  *x509.Certificate
	crl *x509.RevocationList
}

func parseTrust(caDER, crlDER []byte) (*cardTrust, error) {
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	if !ca.IsCA {
		return nil, errors.New("the CA's certificate isn't a CA's")
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		return nil, err
	}
	return &cardTrust{ca, crl}, nil
}

// checkCardCert gives "" when the certificate is the CA's for the UPN, valid now and not revoked by a list still in
// force, else the answer's reason; the list is the CA's own, its next update not passed (the trial's rule: no grace,
// a list out of date refuses every card until a newer one comes).
func checkCardCert(c *x509.Certificate, t *cardTrust, upn string, now time.Time) string {
	roots := x509.NewCertPool()
	roots.AddCert(t.ca)
	_, err := c.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "cert-expired"
	case errors.As(err, new(x509.UnknownAuthorityError)):
		return "cert-other-ca"
	case err != nil:
		return "cert-bad"
	}
	if _, ok := c.PublicKey.(*rsa.PublicKey); !ok {
		return "cert-not-rsa"
	}
	found := false
	for _, u := range upns(c) {
		found = found || strings.EqualFold(u, upn)
	}
	if !found {
		return "cert-other-account"
	}
	if err := t.crl.CheckSignatureFrom(t.ca); err != nil {
		return "crl-bad"
	}
	if !now.Before(t.crl.NextUpdate) {
		return "crl-old"
	}
	for _, r := range t.crl.RevokedCertificateEntries {
		if r.SerialNumber.Cmp(c.SerialNumber) == 0 {
			return "cert-revoked"
		}
	}
	return ""
}
