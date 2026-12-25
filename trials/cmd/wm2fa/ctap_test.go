package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// fakeKey is a FIDO2 key in software behind hidLink: it answers CTAPHID_INIT and CTAP2's makeCredential and
// getAssertion, a keepalive first, its answers split into packets; untouched, it sends keepalives only.
type fakeKey struct {
	t         *testing.T
	priv      *ecdsa.PrivateKey
	id        []byte
	rp        string
	count     uint32
	untouched bool
	cancelled bool
	in        []byte
	want      int
	cmd       byte
	out       [][]byte
}

var fakeCID = [4]byte{1, 2, 3, 4}

func (k *fakeKey) writeReport(p []byte) error {
	if len(p) != ctapReport {
		k.t.Fatalf("a report of %d bytes", len(p))
	}
	if p[4]&0x80 != 0 {
		k.cmd, k.want = p[4], int(p[5])<<8|int(p[6])
		k.in = append([]byte(nil), p[7:min(ctapReport, 7+k.want)]...)
	} else {
		k.in = append(k.in, p[5:min(ctapReport, 5+k.want-len(k.in))]...)
	}
	if len(k.in) < k.want {
		return nil
	}
	switch k.cmd {
	case ctapInit:
		k.reply([4]byte{0xff, 0xff, 0xff, 0xff}, ctapInit, append(append(k.in[:8:8], fakeCID[:]...), 2, 1, 0, 0, 0x05))
	case ctapCancel:
		k.cancelled = true
		k.reply(fakeCID, ctapCBOR, []byte{0x2d})
	case ctapCBOR:
		k.reply(fakeCID, ctapKeepalive, []byte{2})
		if !k.untouched {
			k.reply(fakeCID, ctapCBOR, k.answer(k.in[0], k.in[1:]))
		}
	}
	return nil
}

func (k *fakeKey) readReport(wait time.Duration) ([]byte, error) {
	if len(k.out) == 0 {
		if wait <= 0 {
			return nil, errTimeout
		}
		time.Sleep(min(wait, 20*time.Millisecond))
		return append(fakeCID[:4:4], ctapKeepalive, 0, 1, 2), nil
	}
	p := k.out[0]
	k.out = k.out[1:]
	return p, nil
}

func (k *fakeKey) reply(cid [4]byte, cmd byte, data []byte) {
	p := make([]byte, ctapReport)
	copy(p, cid[:])
	p[4], p[5], p[6] = cmd, byte(len(data)>>8), byte(len(data))
	n := copy(p[7:], data)
	k.out = append(k.out, p)
	for seq := byte(0); n < len(data); seq++ {
		p = make([]byte, ctapReport)
		copy(p, cid[:])
		p[4] = seq
		n += copy(p[5:], data[n:])
		k.out = append(k.out, p)
	}
}

func (k *fakeKey) answer(cmd byte, params []byte) []byte {
	v, rest, err := cborDecode(params, 0)
	m, ok := v.(map[any]any)
	if err != nil || !ok || len(rest) != 0 {
		k.t.Fatalf("the parameters: %v", err)
	}
	cdh, _ := m[int64(1)].([]byte)
	rp := "?"
	if cmd == ctapMake {
		r, _ := m[int64(2)].(map[any]any)
		rp, _ = r["id"].(string)
	} else {
		rp, _ = m[int64(1)].(string)
		cdh, _ = m[int64(2)].([]byte)
	}
	rpHash := sha256.Sum256([]byte(rp))
	k.count++
	auth := binary.BigEndian.AppendUint32(append(rpHash[:], 0x01), k.count)
	switch cmd {
	case ctapMake:
		k.rp = rp
		k.priv, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		k.id = make([]byte, 48)
		rand.Read(k.id)
		pt, _ := k.priv.PublicKey.Bytes()
		auth[32] |= 0x40
		auth = append(auth, make([]byte, 16)...)
		auth = binary.BigEndian.AppendUint16(auth, uint16(len(k.id)))
		auth = append(auth, k.id...)
		auth = append(auth, cborBytes(cborMap{{1, 2}, {3, -7}, {-1, 1}, {-2, pt[1:33]}, {-3, pt[33:]}})...)
		return append([]byte{0}, cborBytes(cborMap{{1, "none"}, {2, auth}, {3, cborMap{}}})...)
	case ctapAssert:
		allow, _ := m[int64(3)].([]any)
		if len(allow) != 1 {
			return []byte{0x2e}
		}
		c, _ := allow[0].(map[any]any)
		if id, _ := c["id"].([]byte); !bytes.Equal(id, k.id) || rp != k.rp {
			return []byte{0x2e}
		}
		h := sha256.Sum256(append(append([]byte(nil), auth...), cdh...))
		sig, _ := ecdsa.SignASN1(rand.Reader, k.priv, h[:])
		return append([]byte{0}, cborBytes(cborMap{{1, cborMap{{"id", k.id}, {"type", "public-key"}}}, {2, auth},
			{3, sig}})...)
	}
	return []byte{0x01}
}

func TestCBORRoundTrip(t *testing.T) {
	in := cborMap{{1, []byte{1, 2, 3}}, {2, "text"}, {3, []any{-7, 0, 23, 24, 255, 256, 65536, 1 << 33}},
		{-1, cborMap{{"rk", false}, {"up", true}}}}
	v, rest, err := cborDecode(cborBytes(in), 0)
	if err != nil || len(rest) != 0 {
		t.Fatalf("decoded: %v, %d left", err, len(rest))
	}
	m := v.(map[any]any)
	if !bytes.Equal(m[int64(1)].([]byte), []byte{1, 2, 3}) || m[int64(2)] != "text" {
		t.Fatalf("got %v", m)
	}
	want := []int64{-7, 0, 23, 24, 255, 256, 65536, 1 << 33}
	for i, e := range m[int64(3)].([]any) {
		if e != want[i] {
			t.Fatalf("item %d: %v, want %d", i, e, want[i])
		}
	}
	o := m[int64(-1)].(map[any]any)
	if o["rk"] != false || o["up"] != true {
		t.Fatalf("options %v", o)
	}
	for _, bad := range [][]byte{{0x5a, 0xff, 0xff, 0xff, 0xff}, {0x9f}, {0xa1, 0x40, 0x01}, {0x18}} {
		if _, _, err := cborDecode(bad, 0); err == nil {
			t.Fatalf("% x taken", bad)
		}
	}
}

func TestCTAPEnrolAndAssert(t *testing.T) {
	k := &fakeKey{t: t}
	d, err := ctapOpen(k)
	if err != nil {
		t.Fatal(err)
	}
	if d.cid != fakeCID {
		t.Fatalf("channel % x", d.cid)
	}
	c, err := d.makeCredential(fidoRP, []byte("S-1-5-21-1-2-3-1001"), "emp1", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.id, k.id) || !c.pub.Equal(&k.priv.PublicKey) || c.format != "none" || c.count != 1 {
		t.Fatalf("the credential: %+v", c)
	}
	n, err := d.getAssertion(fidoRP, c.id, c.pub, time.Second)
	if err != nil || n != 2 {
		t.Fatalf("assertion: %d, %v", n, err)
	}
	if _, err := d.getAssertion(fidoRP, []byte("another key's"), c.pub, time.Second); !errors.Is(err, ctapStatus(0x2e)) {
		t.Fatalf("another credential: %v", err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := d.getAssertion(fidoRP, c.id, &other.PublicKey, time.Second); err == nil {
		t.Fatal("a signature checked with another public key")
	}
	if _, err := d.getAssertion("other.example", c.id, c.pub, time.Second); err == nil {
		t.Fatal("another relying party's data taken")
	}
	k.untouched = true
	if _, err := d.getAssertion(fidoRP, c.id, c.pub, 100*time.Millisecond); !errors.Is(err, errTimeout) || !k.cancelled {
		t.Fatalf("untouched: %v, cancelled %v", err, k.cancelled)
	}
}
