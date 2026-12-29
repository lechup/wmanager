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
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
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
	ctapInfo      = 0x04
	ctapClientPIN = 0x06
	ctapMsg       = 0x83 // CTAP1/U2F's APDUs
)

var (
	errTimeout     = errors.New("timed out")
	errU2FWrongKey = errors.New("U2F: not this key's credential (6a80)")
)

// hidLink carries 64-byte reports, their report id left out, to and from the key.
type hidLink interface {
	writeReport(r []byte) error
	readReport(wait time.Duration) ([]byte, error) // errTimeout when nothing came in wait
}

type ctapDev struct {
	link hidLink
	cid  [4]byte
	// uv: the key verifies its user itself (a fingerprint); the owner's key, its PIN set, refused a credential
	// without its user verified (trial 65, CTAP2 0x36), and the trial's enrolment asks for no PIN, so it asks the key
	// for a token by its own verification (pinToken), then takes U2F's way
	uv    bool
	info  string // the key's versions and options, for the log
	token []byte // a PIN/UV token for the next credential made (pinToken), used once
}

const ctapPINRequired = ctapStatus(0x36)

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
		d.getInfo()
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
	msg := []byte{cmd}
	if params != nil { // a command with no parameters (getInfo) is its byte alone
		msg = append(msg, cborBytes(params)...)
	}
	if err := d.send(ctapCBOR, msg); err != nil {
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

// getInfo reads the key's versions and options (authenticatorGetInfo); a key that doesn't answer is taken as one
// with no built-in user verification.
func (d *ctapDev) getInfo() {
	m, err := d.cbor(ctapInfo, nil, 3*time.Second)
	if err != nil {
		d.info = "no info: " + err.Error()
		return
	}
	opts, _ := m[int64(4)].(map[any]any)
	d.uv, _ = opts["uv"].(bool)
	d.info = fmt.Sprintf("versions %v, options %v", m[int64(1)], opts)
}

// pinToken has the key give a token through PIN/UV protocol 1 (an ECDH agreement, the token sent back under AES):
// with pin empty by its own user verification, a fingerprint (CTAP 2.1's getPinUvAuthTokenUsingUvWithPermissions,
// for making credentials and assertions for rp), else with its PIN (getPINToken). The next makeCredential uses it.
func (d *ctapDev) pinToken(pin, rp string, wait time.Duration) error {
	m, err := d.cbor(ctapClientPIN, cborMap{{1, 1}, {2, 2}}, 3*time.Second)
	if err != nil {
		return fmt.Errorf("the key's agreement: %w", err)
	}
	ck, _ := m[int64(1)].(map[any]any)
	x, _ := ck[int64(-2)].([]byte)
	y, _ := ck[int64(-3)].([]byte)
	peer, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...))
	if err != nil {
		return fmt.Errorf("the key's agreement key: %w", err)
	}
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	z, err := priv.ECDH(peer)
	if err != nil {
		return err
	}
	shared := sha256.Sum256(z)
	block, _ := aes.NewCipher(shared[:])
	pub := priv.PublicKey().Bytes() // 04 || x || y
	plat := cborMap{{1, 2}, {3, -25}, {-1, 1}, {-2, pub[1:33]}, {-3, pub[33:]}}
	params := cborMap{{1, 1}, {2, 6}, {3, plat}, {9, 3}, {10, rp}} // permissions: make credentials, assertions
	if pin != "" {
		h := sha256.Sum256([]byte(pin))
		enc := make([]byte, 16)
		cipher.NewCBCEncrypter(block, make([]byte, 16)).CryptBlocks(enc, h[:16])
		params = cborMap{{1, 1}, {2, 5}, {3, plat}, {6, enc}}
	}
	r, err := d.cbor(ctapClientPIN, params, wait)
	if err != nil {
		return err
	}
	te, _ := r[int64(2)].([]byte)
	if len(te) == 0 || len(te)%16 != 0 {
		return errors.New("the key's token is malformed")
	}
	d.token = make([]byte, len(te))
	cipher.NewCBCDecrypter(block, make([]byte, 16)).CryptBlocks(d.token, te)
	return nil
}

// makeCredential has the key make a credential for the relying party and the user, not resident, the key touched;
// a key with a PIN set that verifies its user itself is asked for a token by its own verification first.
func (d *ctapDev) makeCredential(rp string, user []byte, name string, wait time.Duration) (*fidoCred, error) {
	c, err := d.makeOnce(rp, user, name, wait)
	if !errors.Is(err, ctapPINRequired) {
		return c, err
	}
	d.info += "; CTAP2 make: PIN required"
	if f := os.Getenv("WM_FIDO_PIN_FILE"); f != "" { // the trial's PIN way, the PIN in a file, never on a command line
		pin, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if err := d.pinToken(strings.TrimSpace(string(pin)), rp, wait); err != nil {
			return nil, fmt.Errorf("a token by the PIN: %w", err)
		}
		d.info += "; made with the PIN's token"
		return d.makeOnce(rp, user, name, wait)
	}
	if d.uv {
		if err := d.pinToken("", rp, wait); err == nil {
			d.info += "; made with a token by the key's own verification"
			return d.makeOnce(rp, user, name, wait)
		} else {
			d.info += "; a token by the key's own verification: " + err.Error()
		}
	}
	d.info += "; made through U2F"
	return d.u2fRegister(rp, wait)
}

// u2fRegister makes a credential through CTAP1/U2F's register (an APDU in CTAPHID_MSG), which asks a touch and no
// PIN: the key answers "conditions not satisfied" (6985) until touched, so the APDU is sent again. Its key handle
// is a CTAP2 credential id for the same relying party (CTAP 2's interoperation with U2F: the application's hash is
// the relying party's), its public key a P-256 point. The attestation isn't checked, as with CTAP2's.
func (d *ctapDev) u2fRegister(rp string, wait time.Duration) (*fidoCred, error) {
	chal := make([]byte, 32)
	rand.Read(chal)
	app := sha256.Sum256([]byte(rp))
	apdu := append(append(append([]byte{0, 0x01, 0x03, 0, 0, 0, 64}, chal...), app[:]...), 0, 0)
	deadline := time.Now().Add(wait)
	t0 := time.Now()
	for tries := 1; ; tries++ {
		if err := d.send(ctapMsg, apdu); err != nil {
			return nil, err
		}
		r, err := d.recv(ctapMsg, 3*time.Second)
		if err != nil {
			return nil, fmt.Errorf("U2F register's try %d after %d ms: %w", tries, time.Since(t0).Milliseconds(), err)
		}
		if len(r) < 2 {
			return nil, errors.New("an empty U2F answer")
		}
		sw := int(r[len(r)-2])<<8 | int(r[len(r)-1])
		if sw == 0x6985 {
			if time.Now().After(deadline) {
				return nil, fmt.Errorf("U2F register: not touched in %d tries: %w", tries, errTimeout)
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if sw != 0x9000 {
			return nil, fmt.Errorf("U2F status %04x", sw)
		}
		b := r[:len(r)-2]
		if len(b) < 67 || b[0] != 5 || len(b) < 67+int(b[66]) {
			return nil, errors.New("a malformed U2F registration")
		}
		pub, err := ecdsaFromPoint(b[1:66])
		if err != nil {
			return nil, err
		}
		return &fidoCred{id: append([]byte(nil), b[67:67+int(b[66])]...), pub: pub, format: "fido-u2f"}, nil
	}
}

func (d *ctapDev) makeOnce(rp string, user []byte, name string, wait time.Duration) (*fidoCred, error) {
	cdh := make([]byte, 32)
	rand.Read(cdh)
	params := cborMap{
		{1, cdh},
		{2, cborMap{{"id", rp}, {"name", "wmanager trial"}}},
		{3, cborMap{{"id", user}, {"name", name}, {"displayName", name}}},
		{4, []any{cborMap{{"alg", -7}, {"type", "public-key"}}}},
		{7, cborMap{{"rk", false}}},
	}
	verified := d.token != nil
	if verified { // the user verified for the token: its MAC over the challenge
		mac := hmac.New(sha256.New, d.token)
		mac.Write(cdh)
		params = append(params, cborPair{8, mac.Sum(nil)[:16]}, cborPair{9, 1})
		d.token = nil
	}
	m, err := d.cbor(ctapMake, params, wait)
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
	if verified && flags&0x04 == 0 {
		return nil, errors.New("the key didn't verify its user (no verified flag)")
	}
	c.format, _ = m[int64(1)].(string)
	return c, nil
}

// u2fAuthenticate has the key sign a fresh challenge with a credential through CTAP1/U2F's authenticate (P1 03:
// a touch enforced), sent again while the key answers "conditions not satisfied" (6985) until touched, and checks the
// signature over the application's hash, the flags, the counter and the challenge sent; it returns the counter and
// the flags. "Wrong data" (6a80) is another key's credential.
func (d *ctapDev) u2fAuthenticate(rp string, id []byte, pub *ecdsa.PublicKey, wait time.Duration) (uint32, byte,
	error) {
	if len(id) > 255 {
		return 0, 0, errors.New("a credential id too long for U2F")
	}
	chal := make([]byte, 32)
	rand.Read(chal)
	app := sha256.Sum256([]byte(rp))
	n := 65 + len(id)
	apdu := append([]byte{0, 0x02, 0x03, 0, 0, byte(n >> 8), byte(n)}, chal...)
	apdu = append(append(append(append(apdu, app[:]...), byte(len(id))), id...), 0, 0)
	deadline := time.Now().Add(wait)
	for tries := 1; ; tries++ {
		if err := d.send(ctapMsg, apdu); err != nil {
			return 0, 0, err
		}
		r, err := d.recv(ctapMsg, 3*time.Second)
		if err != nil {
			return 0, 0, fmt.Errorf("U2F authenticate's try %d: %w", tries, err)
		}
		if len(r) < 2 {
			return 0, 0, errors.New("an empty U2F answer")
		}
		sw := int(r[len(r)-2])<<8 | int(r[len(r)-1])
		switch {
		case sw == 0x6985 && time.Now().Before(deadline):
			time.Sleep(200 * time.Millisecond)
			continue
		case sw == 0x6985:
			return 0, 0, fmt.Errorf("U2F authenticate: not touched in %d tries: %w", tries, errTimeout)
		case sw == 0x6a80:
			return 0, 0, errU2FWrongKey
		case sw != 0x9000:
			return 0, 0, fmt.Errorf("U2F status %04x", sw)
		}
		b := r[:len(r)-2]
		if len(b) < 6 {
			return 0, 0, errors.New("a malformed U2F signature")
		}
		flags, count := b[0], binary.BigEndian.Uint32(b[1:5])
		if flags&0x01 == 0 {
			return count, flags, errors.New("the key wasn't touched (no presence flag)")
		}
		h := sha256.Sum256(append(append(app[:], b[:5]...), chal...)) // the challenge's parameter as sent
		if !ecdsa.VerifyASN1(pub, h[:], b[5:]) {
			return count, flags, errors.New("the signature is wrong")
		}
		return count, flags, nil
	}
}

// getAssertion has the key sign a fresh challenge with the credential, the key touched, and checks it; it returns
// the key's counter.
func (d *ctapDev) getAssertion(rp string, id []byte, pub *ecdsa.PublicKey, wait time.Duration) (uint32, error) {
	n, _, err := d.assert(rp, id, pub, false, wait)
	return n, err
}

// assert is getAssertion, with uv asking the key to verify its user itself (CTAP 2.0's "uv" option, a fingerprint);
// it returns the counter and the flags.
func (d *ctapDev) assert(rp string, id []byte, pub *ecdsa.PublicKey, uv bool, wait time.Duration) (uint32, byte,
	error) {
	cdh := make([]byte, 32)
	rand.Read(cdh)
	opts := cborMap{{"up", true}}
	if uv {
		opts = append(opts, cborPair{"uv", true})
	}
	m, err := d.cbor(ctapAssert, cborMap{
		{1, rp},
		{2, cdh},
		{3, []any{cborMap{{"id", id}, {"type", "public-key"}}}},
		{5, opts},
	}, wait)
	if err != nil {
		return 0, 0, err
	}
	a, _ := m[int64(2)].([]byte)
	sig, _ := m[int64(3)].([]byte)
	flags, count, _, err := parseAuthData(a, rp, false)
	if err != nil {
		return 0, 0, err
	}
	if flags&0x01 == 0 {
		return 0, flags, errors.New("the key wasn't touched (no presence flag)")
	}
	if uv && flags&0x04 == 0 {
		return 0, flags, errors.New("the key didn't verify its user (no verified flag)")
	}
	h := sha256.Sum256(append(append([]byte(nil), a...), cdh...))
	if !ecdsa.VerifyASN1(pub, h[:], sig) {
		return 0, flags, errors.New("the signature is wrong")
	}
	return count, flags, nil
}
