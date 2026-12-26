package main

// A CBOR encoder and decoder as small as CTAP2 needs (RFC 8949): unsigned and negative integers, byte and text
// strings, arrays, maps, booleans and null; no floats, no indefinite lengths. A map is written in the order given,
// which the callers keep canonical as CTAP2 asks (by their encoding: 1, 3 before -1, -2, then text keys, the shorter
// first).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

type cborPair struct {
	k, v any
}

type cborMap []cborPair

var errCBOR = errors.New("malformed CBOR")

func cborHead(b *bytes.Buffer, major byte, n uint64) {
	m := major << 5
	switch {
	case n < 24:
		b.WriteByte(m | byte(n))
	case n <= math.MaxUint8:
		b.Write([]byte{m | 24, byte(n)})
	case n <= math.MaxUint16:
		b.Write(binary.BigEndian.AppendUint16([]byte{m | 25}, uint16(n)))
	case n <= math.MaxUint32:
		b.Write(binary.BigEndian.AppendUint32([]byte{m | 26}, uint32(n)))
	default:
		b.Write(binary.BigEndian.AppendUint64([]byte{m | 27}, n))
	}
}

func cborEncode(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			cborHead(b, 0, uint64(x))
		} else {
			cborHead(b, 1, uint64(-1-x))
		}
	case []byte:
		cborHead(b, 2, uint64(len(x)))
		b.Write(x)
	case string:
		cborHead(b, 3, uint64(len(x)))
		b.WriteString(x)
	case []any:
		cborHead(b, 4, uint64(len(x)))
		for _, e := range x {
			cborEncode(b, e)
		}
	case cborMap:
		cborHead(b, 5, uint64(len(x)))
		for _, p := range x {
			cborEncode(b, p.k)
			cborEncode(b, p.v)
		}
	case bool:
		if x {
			b.WriteByte(0xf5)
		} else {
			b.WriteByte(0xf4)
		}
	default:
		panic(fmt.Sprintf("cbor: a %T isn't written", v))
	}
}

func cborBytes(v any) []byte {
	var b bytes.Buffer
	cborEncode(&b, v)
	return b.Bytes()
}

// cborDecode reads one item from b and returns it and what follows it: integers as int64, byte strings as []byte,
// text as string, arrays as []any, maps as map[any]any (keys int64 or string), booleans as bool, null as nil; a tag's
// item without its tag.
func cborDecode(b []byte, depth int) (any, []byte, error) {
	if len(b) == 0 || depth > 16 {
		return nil, nil, errCBOR
	}
	major, info := b[0]>>5, b[0]&31
	b = b[1:]
	var n uint64
	switch {
	case info < 24:
		n = uint64(info)
	case info == 24 && len(b) >= 1:
		n, b = uint64(b[0]), b[1:]
	case info == 25 && len(b) >= 2:
		n, b = uint64(binary.BigEndian.Uint16(b)), b[2:]
	case info == 26 && len(b) >= 4:
		n, b = uint64(binary.BigEndian.Uint32(b)), b[4:]
	case info == 27 && len(b) >= 8:
		n, b = binary.BigEndian.Uint64(b), b[8:]
	default:
		return nil, nil, errCBOR
	}
	switch major {
	case 0, 1:
		if n > math.MaxInt64 {
			return nil, nil, errCBOR
		}
		if major == 1 {
			return -1 - int64(n), b, nil
		}
		return int64(n), b, nil
	case 2, 3:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		if major == 3 {
			return string(b[:n]), b[n:], nil
		}
		return append([]byte(nil), b[:n]...), b[n:], nil
	case 4:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		a := make([]any, 0, n)
		for range n {
			var e any
			var err error
			if e, b, err = cborDecode(b, depth+1); err != nil {
				return nil, nil, err
			}
			a = append(a, e)
		}
		return a, b, nil
	case 5:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		m := make(map[any]any, n)
		for range n {
			var k, v any
			var err error
			if k, b, err = cborDecode(b, depth+1); err != nil {
				return nil, nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, nil, errCBOR
			}
			if v, b, err = cborDecode(b, depth+1); err != nil {
				return nil, nil, err
			}
			m[k] = v
		}
		return m, b, nil
	case 6:
		return cborDecode(b, depth+1)
	case 7:
		switch info {
		case 20:
			return false, b, nil
		case 21:
			return true, b, nil
		case 22, 23:
			return nil, b, nil
		}
	}
	return nil, nil, errCBOR
}
