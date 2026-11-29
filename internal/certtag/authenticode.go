package certtag

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// ErrSignature is an Authenticode signature that doesn't check: the file was changed after it was signed, or the
// signature isn't one.
var ErrSignature = errors.New("certtag: the Authenticode signature doesn't check")

var (
	oidSpcIndirectData = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 4}
	oidSpcPeImageData  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 15}
	oidSHA256          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidContentType     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidRSA             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidECPublicKey     = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

// ImageHash is the Authenticode hash of a PE file (SHA-256): the whole file but its checksum, the data directory's
// entry of the signature table, and that table, which ends the file. Tagging changes none of it.
func ImageHash(pe []byte) ([32]byte, error) {
	f, err := parse(pe)
	if err != nil {
		return [32]byte{}, err
	}
	return f.imageHash(), nil
}

func (f *peFile) imageHash() [32]byte {
	b := f.contents
	dir := f.certSizeOffset - 4 // the entry: the table's offset, then its size
	h := sha256.New()
	h.Write(b[:f.checksumOffset])
	h.Write(b[f.checksumOffset+4 : dir])
	h.Write(b[dir+8 : f.attrCertOffset])
	return [32]byte(h.Sum(nil))
}

// Signer checks a PE file's Authenticode signature, SHA-256 throughout, and returns the certificate that signed
// it: the file's hash as the signature names it, the signed attributes naming that content, and the signer's
// signature over them, by RSA or ECDSA. Whose certificate it is (the release's) is the caller's to check; a tag
// (an extra certificate outside the signature) changes nothing here. Neither the certificate's chain nor its time
// is checked: the release's certificate is named by its hash, not by an authority.
func Signer(pe []byte) (*x509.Certificate, error) {
	f, err := parse(pe)
	if err != nil {
		return nil, err
	}
	bad := func(what string) (*x509.Certificate, error) { return nil, fmt.Errorf("%w: %s", ErrSignature, what) }

	// The content: SpcIndirectDataContent, which names the file's hash
	content := cryptobyte.String(f.sd.content)
	var ci cryptobyte.String
	var got asn1.ObjectIdentifier
	if !content.ReadASN1(&ci, cbasn1.SEQUENCE) || !ci.ReadASN1ObjectIdentifier(&got) {
		return bad("its content")
	}
	if !got.Equal(oidSpcIndirectData) {
		return bad("its content is not Authenticode's")
	}
	var explicit, idc cryptobyte.String
	if !ci.ReadASN1(&explicit, cbasn1.Tag(0).ContextSpecific().Constructed()) || !ci.Empty() ||
		!explicit.ReadASN1(&idc, cbasn1.SEQUENCE) || !explicit.Empty() {
		return bad("its content")
	}
	idcValue := []byte(idc) // what the signed attributes' digest is of: the SEQUENCE's contents
	var data, digestInfo, alg, digest cryptobyte.String
	var dataType asn1.ObjectIdentifier
	if !idc.ReadASN1(&data, cbasn1.SEQUENCE) || !data.ReadASN1ObjectIdentifier(&dataType) || !dataType.Equal(oidSpcPeImageData) {
		return bad("its content is not a PE image's")
	}
	if !idc.ReadASN1(&digestInfo, cbasn1.SEQUENCE) || !idc.Empty() ||
		!digestInfo.ReadASN1(&alg, cbasn1.SEQUENCE) || !digestInfo.ReadASN1(&digest, cbasn1.OCTET_STRING) || !digestInfo.Empty() {
		return bad("the file's hash")
	}
	if !isSHA256(alg) {
		return bad("the file's hash is not SHA-256")
	}
	image := f.imageHash()
	if !bytes.Equal(digest, image[:]) {
		return bad("the file is not the one signed")
	}

	// The one signer
	signers := cryptobyte.String(f.sd.signers)
	var set, si cryptobyte.String
	if !signers.ReadASN1(&set, cbasn1.SET) || !set.ReadASN1(&si, cbasn1.SEQUENCE) || !set.Empty() {
		return bad("not one signer")
	}
	var version int
	var ias, issuer cryptobyte.String
	serial := new(big.Int)
	var dalg, attrsElem, salg, sig cryptobyte.String
	if !si.ReadASN1Integer(&version) || version != 1 ||
		!si.ReadASN1(&ias, cbasn1.SEQUENCE) || !ias.ReadASN1Element(&issuer, cbasn1.SEQUENCE) ||
		!ias.ReadASN1Integer(serial) || !ias.Empty() ||
		!si.ReadASN1(&dalg, cbasn1.SEQUENCE) || !isSHA256(dalg) ||
		!si.ReadASN1Element(&attrsElem, cbasn1.Tag(0).ContextSpecific().Constructed()) ||
		!si.ReadASN1(&salg, cbasn1.SEQUENCE) || !si.ReadASN1(&sig, cbasn1.OCTET_STRING) {
		return bad("its signer")
	}
	// What may follow: the unsigned attributes (a countersignature, a timestamp), which sign nothing here
	if !si.Empty() && (!si.SkipASN1(cbasn1.Tag(1).ContextSpecific().Constructed()) || !si.Empty()) {
		return bad("its signer")
	}

	// The signed attributes: the content's type and its digest
	attrs := cryptobyte.String(attrsElem)
	var list cryptobyte.String
	if !attrs.ReadASN1(&list, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return bad("its signed attributes")
	}
	var typeOK, digestOK bool
	for !list.Empty() {
		var attr, values cryptobyte.String
		var oid asn1.ObjectIdentifier
		if !list.ReadASN1(&attr, cbasn1.SEQUENCE) || !attr.ReadASN1ObjectIdentifier(&oid) ||
			!attr.ReadASN1(&values, cbasn1.SET) || !attr.Empty() {
			return bad("a signed attribute")
		}
		switch {
		case oid.Equal(oidContentType):
			var v asn1.ObjectIdentifier
			if typeOK || !values.ReadASN1ObjectIdentifier(&v) || !values.Empty() || !v.Equal(oidSpcIndirectData) {
				return bad("the signed content type")
			}
			typeOK = true
		case oid.Equal(oidMessageDigest):
			var v cryptobyte.String
			want := sha256.Sum256(idcValue)
			if digestOK || !values.ReadASN1(&v, cbasn1.OCTET_STRING) || !values.Empty() || !bytes.Equal(v, want[:]) {
				return bad("the signed digest")
			}
			digestOK = true
		}
	}
	if !typeOK || !digestOK {
		return bad("its signed attributes lack the content's type or digest")
	}
	// The signature is over the attributes as a SET OF: their [0] tag made SET's
	signed := slices.Clone([]byte(attrsElem))
	signed[0] = 0x31
	sum := sha256.Sum256(signed)

	// The certificate that signs it, by its issuer and serial (the tag's certificate doesn't parse here, nor match)
	var cert *x509.Certificate
	for _, der := range f.sd.certs {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		if bytes.Equal(c.RawIssuer, issuer) && c.SerialNumber.Cmp(serial) == 0 {
			cert = c
			break
		}
	}
	if cert == nil {
		return bad("its signer's certificate isn't in the file")
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
		return bad("its certificate is not for signing code")
	}
	var salgOID asn1.ObjectIdentifier
	if !salg.ReadASN1ObjectIdentifier(&salgOID) {
		return bad("its signature's algorithm")
	}
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if !salgOID.Equal(oidRSA) && !salgOID.Equal(oidSHA256WithRSA) {
			return bad("an RSA key with another algorithm")
		}
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
			return bad("the signer's signature")
		}
	case *ecdsa.PublicKey:
		if !salgOID.Equal(oidECPublicKey) && !salgOID.Equal(oidECDSAWithSHA256) {
			return bad("an ECDSA key with another algorithm")
		}
		if !ecdsa.VerifyASN1(pub, sum[:], sig) {
			return bad("the signer's signature")
		}
	default:
		return bad("its certificate's key is neither RSA nor ECDSA")
	}
	return cert, nil
}

// isSHA256 says whether an AlgorithmIdentifier's contents are SHA-256's (with NULL parameters, or none).
func isSHA256(alg cryptobyte.String) bool {
	var oid asn1.ObjectIdentifier
	if !alg.ReadASN1ObjectIdentifier(&oid) || !oid.Equal(oidSHA256) {
		return false
	}
	return alg.Empty() || alg.SkipASN1(cbasn1.NULL) && alg.Empty()
}
