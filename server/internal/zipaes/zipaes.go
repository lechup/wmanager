// Package zipaes writes a ZIP archive of files encrypted with WinZip's AES-256 (AE-2), which 7-Zip, WinRAR and
// most archivers open with the password (v1.3, requirement 26c: a company's recovery keys exported, decided
// 2026-12-16). Windows' own Explorer doesn't.
//
// The format (WinZip's "AES Encryption Information"): the file deflated, then encrypted with AES-256 in counter mode
// (a 128-bit little-endian counter from 1), its key, an HMAC-SHA1 key and a 2-byte check of the password derived by
// PBKDF2-HMAC-SHA1 (1000 rounds) from the password and a random 16-byte salt; the data is the salt, the check, the
// encrypted bytes and the first 10 bytes of their HMAC. AE-2 stores no CRC: the HMAC checks the data.
package zipaes

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	"time"
	"unicode/utf8"
)

// The format's constants.
const (
	SaltSize   = 16 // AES-256's
	keySize    = 32
	checkSize  = 2
	macSize    = 10
	rounds     = 1000
	methodAES  = 99
	versionAES = 51 // the version to extract: 5.1
	strength   = 3  // AES-256
	vendorAE2  = 2
	extraID    = 0x9901
)

// MaxSize is the largest file it writes (no ZIP64).
const MaxSize = 1 << 30

// File is a file of an archive: its name (UTF-8, at most 255 bytes, one of its kind in the archive) and content.
type File struct {
	Name string
	Data []byte
}

// Write writes a ZIP archive of one file, name (UTF-8, at most 255 bytes), its content data, encrypted under the
// password, with the time it was modified.
func Write(w io.Writer, name string, data []byte, password string, modified time.Time) error {
	return WriteFiles(w, []File{{name, data}}, password, modified)
}

// WriteFiles writes a ZIP archive of the files, in their order, each encrypted under the password with a salt of its
// own (v1.4: the recovery keys and the BIOS passwords in one archive), with the time they were modified.
func WriteFiles(w io.Writer, files []File, password string, modified time.Time) error {
	salts := make([][]byte, len(files))
	for i := range salts {
		salts[i] = make([]byte, SaltSize)
		if _, err := rand.Read(salts[i]); err != nil {
			return err
		}
	}
	return write(w, files, password, modified, salts)
}

func write(w io.Writer, files []File, password string, modified time.Time, salts [][]byte) error {
	seen := map[string]bool{}
	total := 0
	for i, f := range files {
		total += len(f.Data)
		switch {
		case f.Name == "" || len(f.Name) > 255 || !utf8.ValidString(f.Name):
			return errors.New("zipaes: a file's name of 1 to 255 bytes of UTF-8")
		case seen[f.Name]:
			return errors.New("zipaes: a file's name twice")
		case len(salts[i]) != SaltSize:
			return errors.New("zipaes: the salt's size")
		}
		seen[f.Name] = true
	}
	switch {
	case len(files) == 0 || len(files) > 0xffff:
		return errors.New("zipaes: 1 to 65535 files")
	case password == "":
		return errors.New("zipaes: no password")
	case total > MaxSize:
		return errors.New("zipaes: the files are too large")
	}
	var locals, centrals [][]byte
	offset := 0
	for i, f := range files {
		local, central, err := entry(f, password, modified, salts[i], offset)
		if err != nil {
			return err
		}
		locals, centrals = append(locals, local), append(centrals, central)
		offset += len(local)
	}
	size := 0
	for _, c := range centrals {
		size += len(c)
	}
	end := binary.LittleEndian.AppendUint32(nil, 0x06054b50)
	end = binary.LittleEndian.AppendUint16(end, 0)                  // this disk
	end = binary.LittleEndian.AppendUint16(end, 0)                  // the directory's disk
	end = binary.LittleEndian.AppendUint16(end, uint16(len(files))) // entries on this disk
	end = binary.LittleEndian.AppendUint16(end, uint16(len(files))) // entries
	end = binary.LittleEndian.AppendUint32(end, uint32(size))
	end = binary.LittleEndian.AppendUint32(end, uint32(offset))
	end = binary.LittleEndian.AppendUint16(end, 0) // no comment
	for _, part := range append(append(locals, centrals...), end) {
		if _, err := w.Write(part); err != nil {
			return err
		}
	}
	return nil
}

// entry is a file's local header with its data, and its central directory's header, its local header at offset.
func entry(f File, password string, modified time.Time, salt []byte, offset int) (local, central []byte, err error) {
	var packed bytes.Buffer
	fw, err := flate.NewWriter(&packed, flate.BestCompression)
	if err != nil {
		return nil, nil, err
	}
	if _, err := fw.Write(f.Data); err != nil {
		return nil, nil, err
	}
	if err := fw.Close(); err != nil {
		return nil, nil, err
	}
	key, mac, check, err := Keys(password, salt)
	if err != nil {
		return nil, nil, err
	}
	sealed, err := crypt(key, packed.Bytes())
	if err != nil {
		return nil, nil, err
	}
	m := hmac.New(sha1.New, mac)
	m.Write(sealed)
	body := make([]byte, 0, len(salt)+checkSize+len(sealed)+macSize)
	body = append(body, salt...)
	body = append(body, check...)
	body = append(body, sealed...)
	body = append(body, m.Sum(nil)[:macSize]...)

	// The AES extra field: its id, size, the vendor's version (AE-2), "AE", the strength, the real method (deflate)
	extra := binary.LittleEndian.AppendUint16(nil, extraID)
	extra = binary.LittleEndian.AppendUint16(extra, 7)
	extra = binary.LittleEndian.AppendUint16(extra, vendorAE2)
	extra = append(extra, 'A', 'E', strength)
	extra = binary.LittleEndian.AppendUint16(extra, 8)

	dosTime, dosDate := dos(modified)
	const flags = 0x0001 | 0x0800 // encrypted; the name in UTF-8
	header := func(b []byte) []byte {
		b = binary.LittleEndian.AppendUint16(b, versionAES) // to extract
		b = binary.LittleEndian.AppendUint16(b, flags)
		b = binary.LittleEndian.AppendUint16(b, methodAES)
		b = binary.LittleEndian.AppendUint16(b, dosTime)
		b = binary.LittleEndian.AppendUint16(b, dosDate)
		b = binary.LittleEndian.AppendUint32(b, 0) // no CRC in AE-2
		b = binary.LittleEndian.AppendUint32(b, uint32(len(body)))
		b = binary.LittleEndian.AppendUint32(b, uint32(len(f.Data)))
		b = binary.LittleEndian.AppendUint16(b, uint16(len(f.Name)))
		return binary.LittleEndian.AppendUint16(b, uint16(len(extra)))
	}
	local = binary.LittleEndian.AppendUint32(nil, 0x04034b50)
	local = header(local)
	local = append(local, f.Name...)
	local = append(local, extra...)
	local = append(local, body...)

	central = binary.LittleEndian.AppendUint32(nil, 0x02014b50)
	central = binary.LittleEndian.AppendUint16(central, versionAES) // made by: MS-DOS's attributes, 5.1
	central = header(central)
	central = binary.LittleEndian.AppendUint16(central, 0)              // no comment
	central = binary.LittleEndian.AppendUint16(central, 0)              // its disk
	central = binary.LittleEndian.AppendUint16(central, 0)              // internal attributes
	central = binary.LittleEndian.AppendUint32(central, 0)              // external attributes
	central = binary.LittleEndian.AppendUint32(central, uint32(offset)) // the local header's offset
	central = append(central, f.Name...)
	central = append(central, extra...)
	return local, central, nil
}

// Keys derives the AES key, the HMAC key and the password's check from the password and the salt.
func Keys(password string, salt []byte) (key, mac, check []byte, err error) {
	dk, err := pbkdf2.Key(sha1.New, password, salt, rounds, 2*keySize+checkSize)
	if err != nil {
		return nil, nil, nil, err
	}
	return dk[:keySize], dk[keySize : 2*keySize], dk[2*keySize:], nil
}

// crypt encrypts (or decrypts) with AES in WinZip's counter mode: the counter a 128-bit little-endian number from 1.
func crypt(key, in []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(in))
	var counter, stream [aes.BlockSize]byte
	for off := 0; off < len(in); off += aes.BlockSize {
		for i := range counter {
			counter[i]++
			if counter[i] != 0 {
				break
			}
		}
		block.Encrypt(stream[:], counter[:])
		n := min(aes.BlockSize, len(in)-off)
		for i := range n {
			out[off+i] = in[off+i] ^ stream[i]
		}
	}
	return out, nil
}

// Open is the reverse of Write's encryption, for its tests and a check: the file's content from the data of a ZIP's
// entry (the salt, the check, the encrypted bytes, the HMAC), deflated.
func Open(body []byte, password string) ([]byte, error) {
	if len(body) < SaltSize+checkSize+macSize {
		return nil, errors.New("zipaes: too short")
	}
	salt, check := body[:SaltSize], body[SaltSize:SaltSize+checkSize]
	sealed, sum := body[SaltSize+checkSize:len(body)-macSize], body[len(body)-macSize:]
	key, mac, want, err := Keys(password, salt)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(check, want) {
		return nil, errors.New("zipaes: a wrong password")
	}
	m := hmac.New(sha1.New, mac)
	m.Write(sealed)
	if !hmac.Equal(m.Sum(nil)[:macSize], sum) {
		return nil, errors.New("zipaes: the data was changed")
	}
	packed, err := crypt(key, sealed)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(flate.NewReader(bytes.NewReader(packed)))
}

// dos is a time as ZIP keeps it: MS-DOS's, to 2 seconds, from 1980.
func dos(t time.Time) (uint16, uint16) {
	if t.Year() < 1980 {
		t = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return uint16(t.Hour()<<11 | t.Minute()<<5 | t.Second()/2), uint16((t.Year()-1980)<<9 | int(t.Month())<<5 | t.Day())
}
