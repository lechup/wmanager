package main

// Trial F3: a FIDO2 key as the second factor, offline. A service has no window for Windows' webauthn.dll, so it speaks
// CTAP2 to the key itself, over HID (CTAPHID, FIDO's Client to Authenticator Protocol 2.1): a channel asked for, then
// CBOR commands in 64-byte reports, the key sending keepalives while it waits to be touched. The enrolment makes a
// credential the key doesn't keep (not resident: its id is the key's own wrapped private key); the agent keeps the id
// and the public key for the account, and at a sign-in asks the key for an assertion over a fresh challenge with
// that id, checking the relying party's hash, the presence flag, the signature and the counter. The key's
// attestation isn't checked (the trial asks what works offline, not which keys a company allows).

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	fidoRP        = "wmanager.trial"
	ctapInit      = 0x86
	ctapCBOR      = 0x90
	ctapCancel    = 0x91
	ctapKeepalive = 0xbb
	ctapError     = 0xbf
	ctapReport    = 64
	ctapMake      = 0x01
	ctapAssert    = 0x02
)

var errTimeout = errors.New("timed out")

// hidLink carries 64-byte reports, their report id left out, to and from the key.
type hidLink interface {
	writeReport(r []byte) error
	readReport(wait time.Duration) ([]byte, error) // errTimeout when nothing came in wait
}

type ctapDev struct {
	link hidLink
	cid  [4]byte
}

// ctapStatus is an authenticator's CTAP2 status, not 0.
type ctapStatus byte

func (s ctapStatus) Error() string {
	name := map[ctapStatus]string{0x27: "operation denied", 0x2d: "cancelled", 0x2e: "no credentials",
		0x2f: "user action timeout", 0x36: "PIN required"}[s]
	return fmt.Sprintf("CTAP2 status 0x%02x %s", byte(s), name)
}

// ctapOpen asks the key for a channel of its own (CTAPHID_INIT on the broadcast channel, a nonce echoed).
func ctapOpen(link hidLink) (*ctapDev, error) {
	d := &ctapDev{link: link, cid: [4]byte{0xff, 0xff, 0xff, 0xff}}
	nonce := make([]byte, 8)
	rand.Read(nonce)
	if err := d.send(ctapInit, nonce); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		r, err := d.recv(ctapInit, time.Until(deadline))
		if err != nil {
			return nil, fmt.Errorf("the key's channel: %w", err)
		}
		if len(r) < 17 || !bytes.Equal(r[:8], nonce) {
			continue // another program's answer
		}
		copy(d.cid[:], r[8:12])
		if r[16]&0x04 == 0 {
			return nil, errors.New("the key speaks no CTAP2 (U2F only)")
		}
		return d, nil
	}
}

// send splits a message into an initial packet (channel, command, length, 57 bytes) and continuations (channel,
// sequence, 59 bytes).
func (d *ctapDev) send(cmd byte, data []byte) error {
	if len(data) > 7609 {
		return errors.New("a message too long for CTAPHID")
	}
	p := make([]byte, ctapReport)
	copy(p, d.cid[:])
	p[4], p[5], p[6] = cmd, byte(len(data)>>8), byte(len(data))
	n := copy(p[7:], data)
	if err := d.link.writeReport(p); err != nil {
		return err
	}
	for seq := byte(0); n < len(data); seq++ {
		clear(p)
		copy(p, d.cid[:])
		p[4] = seq
		n += copy(p[5:], data[n:])
		if err := d.link.writeReport(p); err != nil {
			return err
		}
	}
	return nil
}

// recv reads one message of the command cmd on the channel, keepalives and other channels' packets skipped.
func (d *ctapDev) recv(cmd byte, wait time.Duration) ([]byte, error) {
	deadline := time.Now().Add(wait)
	for {
		p, err := d.link.readReport(time.Until(deadline))
		if err != nil {
			return nil, err
		}
		if len(p) < 8 || !bytes.Equal(p[:4], d.cid[:]) || p[4]&0x80 == 0 || p[4] == ctapKeepalive {
			continue
		}
		if p[4] == ctapError {
			return nil, fmt.Errorf("CTAPHID error 0x%02x", p[7])
		}
		if p[4] != cmd {
			return nil, fmt.Errorf("an answer 0x%02x to 0x%02x", p[4], cmd)
		}
		total := int(p[5])<<8 | int(p[6])
		if total > 7609 {
			return nil, errors.New("a message longer than CTAPHID's")
		}
		out := append([]byte(nil), p[7:min(len(p), 7+total)]...)
		for seq := byte(0); len(out) < total; seq++ {
			if p, err = d.link.readReport(time.Until(deadline)); err != nil {
				return nil, err
			}
			if len(p) < 6 || !bytes.Equal(p[:4], d.cid[:]) {
				continue
			}
			if p[4] != seq {
				return nil, errors.New("a packet out of order")
			}
			out = append(out, p[5:min(len(p), 5+total-len(out))]...)
		}
		return out, nil
	}
}

// cbor sends a CTAP2 command with its parameters and returns its answer's map; past wait (the key not touched) it
// cancels the command.
func (d *ctapDev) cbor(cmd byte, params cborMap, wait time.Duration) (map[any]any, error) {
	if err := d.send(ctapCBOR, append([]byte{cmd}, cborBytes(params)...)); err != nil {
		return nil, err
	}
	r, err := d.recv(ctapCBOR, wait)
	if errors.Is(err, errTimeout) {
		if d.send(ctapCancel, nil) == nil {
			d.recv(ctapCBOR, 2*time.Second) // the key's "cancelled"
		}
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	if len(r) == 0 {
		return nil, errors.New("an empty answer")
	}
	if r[0] != 0 {
		return nil, ctapStatus(r[0])
	}
	v, _, err := cborDecode(r[1:], 0)
	m, ok := v.(map[any]any)
	if err != nil || !ok {
		return nil, errCBOR
	}
	return m, nil
}

type fidoCred struct {
	id     []byte
	pub    *ecdsa.PublicKey
	count  uint32
	aaguid []byte
	format string
}

// parseAuthData reads the authenticator's data: the relying party's hash (checked), the flags and the counter, and
// with attested the credential made: its id and its ES256 public key (COSE).
func parseAuthData(a []byte, rp string, attested bool) (byte, uint32, *fidoCred, error) {
	if len(a) < 37 {
		return 0, 0, nil, errors.New("the authenticator's data is too short")
	}
	if h := sha256.Sum256([]byte(rp)); !bytes.Equal(a[:32], h[:]) {
		return 0, 0, nil, errors.New("another relying party's data")
	}
	flags, count := a[32], binary.BigEndian.Uint32(a[33:37])
	if !attested {
		return flags, count, nil, nil
	}
	if flags&0x40 == 0 || len(a) < 55 {
		return 0, 0, nil, errors.New("no credential in the data")
	}
	l := int(binary.BigEndian.Uint16(a[53:55]))
	if len(a) < 55+l {
		return 0, 0, nil, errors.New("the credential's id is cut off")
	}
	k, _, err := cborDecode(a[55+l:], 0)
	m, ok := k.(map[any]any)
	if err != nil || !ok || m[int64(1)] != int64(2) || m[int64(3)] != int64(-7) || m[int64(-1)] != int64(1) {
		return 0, 0, nil, errors.New("not an ES256 key on P-256")
	}
	x, _ := m[int64(-2)].([]byte)
	y, _ := m[int64(-3)].([]byte)
	if len(x) != 32 || len(y) != 32 {
		return 0, 0, nil, errors.New("the key's point is malformed")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return 0, 0, nil, err
	}
	return flags, count, &fidoCred{id: append([]byte(nil), a[55:55+l]...), pub: pub, count: count,
		aaguid: append([]byte(nil), a[37:53]...)}, nil
}

// ecdsaFromPoint reads an uncompressed P-256 point, as the agent keeps a credential's public key.
func ecdsaFromPoint(b []byte) (*ecdsa.PublicKey, error) {
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b)
}

// makeCredential has the key make a credential for the relying party and the user, not resident, the key touched.
func (d *ctapDev) makeCredential(rp string, user []byte, name string, wait time.Duration) (*fidoCred, error) {
	cdh := make([]byte, 32)
	rand.Read(cdh)
	m, err := d.cbor(ctapMake, cborMap{
		{1, cdh},
		{2, cborMap{{"id", rp}, {"name", "wmanager trial"}}},
		{3, cborMap{{"id", user}, {"name", name}, {"displayName", name}}},
		{4, []any{cborMap{{"alg", -7}, {"type", "public-key"}}}},
		{7, cborMap{{"rk", false}}},
	}, wait)
	if err != nil {
		return nil, err
	}
	a, _ := m[int64(2)].([]byte)
	flags, _, c, err := parseAuthData(a, rp, true)
	if err != nil {
		return nil, err
	}
	if flags&0x01 == 0 {
		return nil, errors.New("the key wasn't touched (no presence flag)")
	}
	c.format, _ = m[int64(1)].(string)
	return c, nil
}

// getAssertion has the key sign a fresh challenge with the credential, the key touched, and checks it; it returns
// the key's counter.
func (d *ctapDev) getAssertion(rp string, id []byte, pub *ecdsa.PublicKey, wait time.Duration) (uint32, error) {
	cdh := make([]byte, 32)
	rand.Read(cdh)
	m, err := d.cbor(ctapAssert, cborMap{
		{1, rp},
		{2, cdh},
		{3, []any{cborMap{{"id", id}, {"type", "public-key"}}}},
		{5, cborMap{{"up", true}}},
	}, wait)
	if err != nil {
		return 0, err
	}
	a, _ := m[int64(2)].([]byte)
	sig, _ := m[int64(3)].([]byte)
	flags, count, _, err := parseAuthData(a, rp, false)
	if err != nil {
		return 0, err
	}
	if flags&0x01 == 0 {
		return 0, errors.New("the key wasn't touched (no presence flag)")
	}
	h := sha256.Sum256(append(append([]byte(nil), a...), cdh...))
	if !ecdsa.VerifyASN1(pub, h[:], sig) {
		return 0, errors.New("the signature is wrong")
	}
	return count, nil
}
