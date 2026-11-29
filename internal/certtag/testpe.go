package certtag

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// TestPE makes a minimal PE32+ exe whose attribute certificate table holds a SignedData shaped like an Authenticode
// signature, with the given certificates (none: no certificate set), and data appended after it: for the tests of
// the programs that tag an exe and read its tag. It is never a real signature. Whether Windows accepts a real one
// with a tag is trial 2, on a virtual machine.
func TestPE(certs [][]byte, appended []byte) ([]byte, error) {
	contentType, err := asn1.Marshal(oidSignedData)
	if err != nil {
		return nil, err
	}
	version, err := asn1.Marshal(1)
	if err != nil {
		return nil, err
	}
	content, err := asn1.Marshal(struct{ Type asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 4}})
	if err != nil {
		return nil, err
	}
	sd := signedData{
		contentType: contentType,
		version:     version,
		digests:     []byte{0x31, 0x00},
		content:     content,
		hasCerts:    len(certs) > 0,
		certs:       certs,
		signers:     []byte{0x31, 0x00},
	}
	der, err := sd.marshal()
	if err != nil {
		return nil, err
	}
	der = append(der, appended...)
	for len(der)&7 != 0 {
		der = append(der, 0)
	}

	var b bytes.Buffer
	dos := make([]byte, 64)
	copy(dos, "MZ")
	binary.LittleEndian.PutUint32(dos[peHeaderOffsetPos:], 64)
	b.Write(dos)
	b.WriteString("PE\x00\x00")
	fh := make([]byte, fileHeaderSize)
	binary.LittleEndian.PutUint16(fh[0:], 0x8664)
	binary.LittleEndian.PutUint16(fh[16:], 240) // SizeOfOptionalHeader: 112 + 16 data directories
	binary.LittleEndian.PutUint16(fh[18:], 0x22)
	b.Write(fh)
	opt := make([]byte, 240)
	binary.LittleEndian.PutUint16(opt, pe32PlusMagic)
	binary.LittleEndian.PutUint32(opt[108:], 16)
	tableAt := b.Len() + len(opt)
	binary.LittleEndian.PutUint32(opt[112+8*certTableIndex:], uint32(tableAt))
	binary.LittleEndian.PutUint32(opt[112+8*certTableIndex+4:], uint32(8+len(der)))
	b.Write(opt)
	binary.Write(&b, binary.LittleEndian, uint32(8+len(der)))
	binary.Write(&b, binary.LittleEndian, uint16(certRevision))
	binary.Write(&b, binary.LittleEndian, uint16(certTypePKCS7))
	b.Write(der)
	return b.Bytes(), nil
}

// TestSigned is a PE file (TestPE's) signed the way Authenticode signs one (SHA-256, ECDSA), by the certificate
// given, for the tests of Signer and of the programs that check an installer; osslsigncode's own signatures are
// checked in CI (tests/ci/check-certtag.sh).
func TestSigned(key *ecdsa.PrivateKey, cert *x509.Certificate) ([]byte, error) {
	pe, err := TestPE([][]byte{cert.Raw}, nil)
	if err != nil {
		return nil, err
	}
	f, err := parse(pe)
	if err != nil {
		return nil, err
	}
	hash := f.imageHash()
	oid := func(b *cryptobyte.Builder, o asn1.ObjectIdentifier) { b.AddASN1ObjectIdentifier(o) }
	sha := func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { oid(b, oidSHA256); b.AddASN1NULL() })
	}
	// SpcIndirectDataContent: SpcPeImageData (empty here), then the file's hash
	var idc cryptobyte.Builder
	idc.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			oid(b, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 15})
			b.AddASN1(cbasn1.SEQUENCE, func(*cryptobyte.Builder) {})
		})
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { sha(b); b.AddASN1OctetString(hash[:]) })
	})
	idcDER, err := idc.Bytes()
	if err != nil {
		return nil, err
	}
	inner := cryptobyte.String(idcDER)
	var idcValue cryptobyte.String
	inner.ReadASN1(&idcValue, cbasn1.SEQUENCE)
	digest := sha256.Sum256(idcValue)
	attrs := func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			oid(b, oidContentType)
			b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) { oid(b, oidSpcIndirectData) })
		})
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			oid(b, oidMessageDigest)
			b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) { b.AddASN1OctetString(digest[:]) })
		})
	}
	var set cryptobyte.Builder
	set.AddASN1(cbasn1.SET, attrs)
	setDER, err := set.Bytes()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(setDER)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		return nil, err
	}
	var sd cryptobyte.Builder
	sd.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		oid(b, oidSignedData)
		b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1Int64(1)
				b.AddASN1(cbasn1.SET, sha)
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					oid(b, oidSpcIndirectData)
					b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) { b.AddBytes(idcDER) })
				})
				b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) { b.AddBytes(cert.Raw) })
				b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddASN1Int64(1)
						b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
							b.AddBytes(cert.RawIssuer)
							b.AddASN1BigInt(cert.SerialNumber)
						})
						sha(b)
						b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), attrs)
						b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { oid(b, oidECDSAWithSHA256) })
						b.AddASN1OctetString(sig)
					})
				})
			})
		})
	})
	der, err := sd.Bytes()
	if err != nil {
		return nil, err
	}
	return f.build(der, nil), nil
}
