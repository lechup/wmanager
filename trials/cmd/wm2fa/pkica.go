package main

// Trial F8's test CA, a company's PKI in small: a CA, a card's certificate issued for a public key the card made
// (its UPN in the subject alternative names, the smart card sign-in's extended key usage), and revocation lists. Run on
// the host (main_other.go) and in the test.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"
)

func newCA(name string, now time.Time) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	return key, der, err
}

// sanUPN is the subject alternative names' extension holding one UPN as an otherName.
func sanUPN(upn string) (pkix.Extension, error) {
	value, err := asn1.MarshalWithParams(upn, "utf8")
	if err != nil {
		return pkix.Extension{}, err
	}
	other, err := asn1.MarshalWithParams(otherName{oidUPN,
		asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: value}}, "tag:0")
	if err != nil {
		return pkix.Extension{}, err
	}
	names, err := asn1.Marshal([]asn1.RawValue{{FullBytes: other}})
	return pkix.Extension{Id: oidSAN, Value: names}, err
}

func issueCard(caDER []byte, caKey crypto.Signer, pub *rsa.PublicKey, upn string, serial int64,
	notBefore, notAfter time.Time) ([]byte, error) {
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	san, err := sanUPN(upn)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: upn},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{oidSmartCardEKU}, ExtraExtensions: []pkix.Extension{san}}
	return x509.CreateCertificate(rand.Reader, tpl, ca, pub, caKey)
}

// makeCRL makes the CA's revocation list; its next update may be in the past, to make a list out of date.
func makeCRL(caDER []byte, caKey crypto.Signer, number int64, next time.Time, revoked ...int64) ([]byte, error) {
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	this := next.Add(-24 * time.Hour)
	if now := time.Now(); now.Before(next) {
		this = now.Add(-time.Hour)
	}
	tpl := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: this, NextUpdate: next}
	for _, s := range revoked {
		tpl.RevokedCertificateEntries = append(tpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: this})
	}
	return x509.CreateRevocationList(rand.Reader, tpl, ca, caKey)
}
