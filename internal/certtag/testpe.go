package certtag

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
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
