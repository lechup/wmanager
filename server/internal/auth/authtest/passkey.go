// Package authtest has a software passkey for tests: it writes what a browser and a security key would send back
// for the panel's passkeys. It is never used outside tests.
package authtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	jsonv1 "encoding/json"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// Passkey is one software passkey, for one relying party id and origin.
type Passkey struct {
	RPID, Origin string
	key          *ecdsa.PrivateKey
	id           []byte
	counter      uint32
	// NoUV answers with the user's presence only, not their verification (a security key without its PIN)
	NoUV bool
	// handle is the account's id the panel gave at the registration: a resident passkey gives it back when asked
	// with no passkeys listed (a passkey alone, no e-mail typed)
	handle string
}

// NewPasskey makes a passkey for the relying party id and origin.
func NewPasskey(rpID, origin string) *Passkey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &Passkey{RPID: rpID, Origin: origin, key: k, id: id}
}

// WithOrigin is the same key answering as if from another origin (a phishing page).
func (p *Passkey) WithOrigin(origin string) *Passkey {
	q := *p
	q.Origin = origin
	return &q
}

var b64 = base64.RawURLEncoding

type publicKey struct {
	Challenge string `json:"challenge"`
	User      struct {
		ID string `json:"id"`
	} `json:"user"`
	AllowCredentials []struct {
		ID string `json:"id"`
	} `json:"allowCredentials"`
}

func parse(options []byte) (publicKey, error) {
	var o struct {
		PublicKey publicKey `json:"publicKey"`
	}
	if err := jsonv1.Unmarshal(options, &o); err != nil || o.PublicKey.Challenge == "" {
		return o.PublicKey, fmt.Errorf("no challenge in %s: %v", options, err)
	}
	return o.PublicKey, nil
}

func challenge(options []byte) (string, error) {
	pk, err := parse(options)
	return pk.Challenge, err
}

func (p *Passkey) clientData(typ, challenge string) []byte {
	b, _ := jsonv1.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": p.Origin})
	return b
}

func (p *Passkey) authData(flags byte, attested bool) []byte {
	rpHash := sha256.Sum256([]byte(p.RPID))
	p.counter++
	ad := append([]byte{}, rpHash[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, p.counter)
	if attested {
		ad = append(ad, make([]byte, 16)...) // AAGUID
		ad = binary.BigEndian.AppendUint16(ad, uint16(len(p.id)))
		ad = append(ad, p.id...)
		enc, _ := cbor.CoreDetEncOptions().EncMode()
		x, y := p.key.X.FillBytes(make([]byte, 32)), p.key.Y.FillBytes(make([]byte, 32))
		key, _ := enc.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
		ad = append(ad, key...)
	}
	return ad
}

// Register answers the options of navigator.credentials.create.
func (p *Passkey) Register(options []byte) ([]byte, error) {
	pk, err := parse(options)
	if err != nil {
		return nil, err
	}
	ch := pk.Challenge
	p.handle = pk.User.ID
	flags := byte(0x45) // present, verified, attested
	if p.NoUV {
		flags = 0x41
	}
	enc, _ := cbor.CoreDetEncOptions().EncMode()
	att, err := enc.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": p.authData(flags, true)})
	if err != nil {
		return nil, err
	}
	return jsonv1.Marshal(map[string]any{
		"id": b64.EncodeToString(p.id), "rawId": b64.EncodeToString(p.id), "type": "public-key",
		"response": map[string]string{
			"attestationObject": b64.EncodeToString(att),
			"clientDataJSON":    b64.EncodeToString(p.clientData("webauthn.create", ch)),
		},
	})
}

// Assert answers the options of navigator.credentials.get.
func (p *Passkey) Assert(options []byte) ([]byte, error) {
	pk, err := parse(options)
	if err != nil {
		return nil, err
	}
	ch := pk.Challenge
	flags := byte(0x05) // the user present and verified
	if p.NoUV {
		flags = 0x01
	}
	ad := p.authData(flags, false)
	cd := p.clientData("webauthn.get", ch)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	if err != nil {
		return nil, err
	}
	response := map[string]string{
		"authenticatorData": b64.EncodeToString(ad),
		"clientDataJSON":    b64.EncodeToString(cd),
		"signature":         b64.EncodeToString(sig),
	}
	if len(pk.AllowCredentials) == 0 && p.handle != "" { // asked with none listed: it says whose it is
		response["userHandle"] = p.handle
	}
	return jsonv1.Marshal(map[string]any{
		"id": b64.EncodeToString(p.id), "rawId": b64.EncodeToString(p.id), "type": "public-key", "response": response,
	})
}

// SetHandle sets the account's id the passkey gives back (to play one registered for another account), base64url.
func (p *Passkey) SetHandle(h string) { p.handle = h }

// SetCounter sets the signature counter the next answer counts from (to play a cloned authenticator).
func (p *Passkey) SetCounter(n uint32) { p.counter = n }
