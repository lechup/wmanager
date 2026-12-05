package main

// The wire: RustDesk's length-prefixed frames, the secretbox stream cipher of a secured
// connection, and AddrMangle, the address encoding inside the protocol's socket_addr fields.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/nacl/secretbox"
)

// readFrame reads one frame: a 1-4 byte little-endian header whose two low bits are the header
// length minus one and whose other bits are the payload length.
func readFrame(r io.Reader, max int) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:1]); err != nil {
		return nil, err
	}
	hl := int(h[0]&3) + 1
	if hl > 1 {
		if _, err := io.ReadFull(r, h[1:hl]); err != nil {
			return nil, err
		}
	}
	n := int(binary.LittleEndian.Uint32(h[:]) >> 2)
	if n > max {
		return nil, fmt.Errorf("frame of %d bytes over the limit %d", n, max)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func encodeFrame(data []byte) []byte {
	n := len(data)
	var h []byte
	switch {
	case n <= 0x3F:
		h = []byte{byte(n << 2)}
	case n <= 0x3FFF:
		v := uint32(n<<2) | 1
		h = []byte{byte(v), byte(v >> 8)}
	case n <= 0x3FFFFF:
		v := uint32(n<<2) | 2
		h = []byte{byte(v), byte(v >> 8), byte(v >> 16)}
	default:
		v := uint32(n<<2) | 3
		h = []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
	}
	return append(h, data...)
}

// cipherState is hbb_common's Encrypt: secretbox with a nonce that is a per-direction counter
// (little-endian, first message 1). Version 0 uses one key both ways; version 1 one per direction.
type cipherState struct {
	sendKey, recvKey [32]byte
	sendSeq, recvSeq uint64
}

func seqNonce(seq uint64) *[24]byte {
	var n [24]byte
	binary.LittleEndian.PutUint64(n[:8], seq)
	return &n
}

func (c *cipherState) seal(msg []byte) []byte {
	c.sendSeq++
	return secretbox.Seal(nil, msg, seqNonce(c.sendSeq), &c.sendKey)
}

// open leaves frames of 0 or 1 byte alone, as the client does: an empty frame is a heartbeat.
func (c *cipherState) open(b []byte) ([]byte, error) {
	if len(b) <= 1 {
		return b, nil
	}
	c.recvSeq++
	out, ok := secretbox.Open(nil, b, seqNonce(c.recvSeq), &c.recvKey)
	if !ok {
		return nil, errors.New("decryption error")
	}
	return out, nil
}

// deriveSubkey is version 1's split: keyed BLAKE2b-256 over the context, the direction, both
// versions and both ephemeral public keys (the initiator is the side that sealed the key).
func deriveSubkey(key []byte, dir byte, advertised, picked uint32, initiatorPk, responderPk []byte) [32]byte {
	h, err := blake2b.New(32, key)
	if err != nil {
		panic(err)
	}
	var v [4]byte
	h.Write([]byte("rdkx-spl"))
	h.Write([]byte{dir})
	binary.LittleEndian.PutUint32(v[:], advertised)
	h.Write(v[:])
	binary.LittleEndian.PutUint32(v[:], picked)
	h.Write(v[:])
	h.Write(initiatorPk)
	h.Write(responderPk)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// mangle is AddrMangle::encode: an IPv4 address and port mixed with the time in microseconds,
// as a little-endian u128 without its trailing zero bytes; IPv6 is the 16 bytes and the port.
func mangle(a net.Addr) []byte {
	var ip net.IP
	var port int
	switch x := a.(type) {
	case *net.TCPAddr:
		ip, port = x.IP, x.Port
	case *net.UDPAddr:
		ip, port = x.IP, x.Port
	}
	ip4 := ip.To4()
	if ip4 == nil {
		out := append([]byte{}, ip.To16()...)
		return append(out, byte(port), byte(port>>8))
	}
	tm := uint64(uint32(time.Now().UnixMicro()))
	ipn := uint64(binary.LittleEndian.Uint32(ip4))
	v := new(big.Int).Lsh(new(big.Int).SetUint64(ipn+tm), 49)
	v.Or(v, new(big.Int).Lsh(new(big.Int).SetUint64(tm), 17))
	v.Or(v, new(big.Int).SetUint64(uint64(port)+(tm&0xFFFF)))
	be := v.Bytes()
	for i, j := 0, len(be)-1; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return be
}

// unmangle is AddrMangle::decode, for the logs.
func unmangle(b []byte) string {
	if len(b) == 18 {
		return net.JoinHostPort(net.IP(b[:16]).String(), fmt.Sprint(binary.LittleEndian.Uint16(b[16:])))
	}
	if len(b) > 16 {
		return "?"
	}
	le := make([]byte, 16)
	copy(le, b)
	be := make([]byte, 16)
	for i := range le {
		be[15-i] = le[i]
	}
	n := new(big.Int).SetBytes(be)
	mask32 := new(big.Int).SetUint64(0xFFFFFFFF)
	tm := new(big.Int).And(new(big.Int).Rsh(n, 17), mask32)
	ipv := new(big.Int).Sub(new(big.Int).Rsh(n, 49), tm)
	ipv.And(ipv, mask32)
	port := new(big.Int).Sub(new(big.Int).And(n, big.NewInt(0xFFFFFF)), new(big.Int).And(tm, big.NewInt(0xFFFF)))
	port.And(port, big.NewInt(0xFFFF)) // `as u16`
	var ip [4]byte
	binary.LittleEndian.PutUint32(ip[:], uint32(ipv.Uint64()))
	return net.JoinHostPort(net.IP(ip[:]).String(), port.String())
}
