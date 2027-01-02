// Package seal seals a secret to a computer's sealing key, and opens it on that computer (v1.5, part 45a; part A of
// docs/identity.md; docs/agent.md, "The sealing keys"). Each computer has an RSA-2048 key in its TPM that decrypts
// only, SYSTEM's alone, and gives its public key signed by its own key (agentproto.SealKeyDigest); whoever seals
// checks that signature against the computer's id in the state it verified (CheckKey), so a hacked server can't pass
// off a key of its own. A secret is sealed with a random AES-256-GCM key wrapped by RSA-OAEP with SHA-256, the whole
// signed by the sealing computer's key (agentproto.SealedDigest): the receiver opens only what a computer of its
// verified state sealed to it, for the purpose and the job it expects.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

// Format is the sealed blob's format. Neither the signature nor the ciphertext's header names it: they begin with
// agentproto.SealedPrefix ("sealed v1"), which another format changes with it.
const Format = 1

// KeyBits is a sealing key's size, and MaxSecret the most a blob seals.
const (
	KeyBits   = 2048
	MaxSecret = 64 << 10
)

// Sealed is a secret sealed to a computer.
type Sealed struct {
	Format    int    `json:"format"`
	Sealer    string `json:"sealer"`     // the sealing computer's id
	SealerKey []byte `json:"sealer_key"` // its public key (PKIX DER), whose SHA-256 is its id
	Receiver  string `json:"receiver"`   // the id of the computer it is sealed to
	Purpose   string `json:"purpose"`    // what the secret is for (PurposeForm)
	Job       string `json:"job"`        // the job's hash, or what stands for it (JobForm)
	Key       []byte `json:"key"`        // the AES-256 key, wrapped by the receiver's sealing key (RSA-OAEP, SHA-256)
	Nonce     []byte `json:"nonce"`      // AES-GCM's
	Data      []byte `json:"data"`       // the secret, AES-256-GCM, the header (aad) bound to it
	Signature []byte `json:"signature"`  // the sealer's, over agentproto.SealedDigest (ASN.1)
}

// A purpose: a word, lower-case, with ':', '.' and '-' inside (e.g. "second-factor", "script:join"); a job: its hash
// in hex, or an id standing for it.
const (
	PurposeForm = `^[a-z][a-z0-9:.-]{0,63}$`
	JobForm     = `^[0-9A-Za-z-]{1,128}$`
)

var (
	purposeRe = regexp.MustCompile(PurposeForm)
	jobRe     = regexp.MustCompile(JobForm)
	idRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Errors of Open.
var (
	ErrNotOurs  = errors.New("seal: sealed to another computer, or for another purpose or job")
	ErrSealer   = errors.New("seal: not sealed by a computer of the state, or its signature doesn't check")
	ErrDamaged  = errors.New("seal: the sealed secret doesn't open")
	ErrBadInput = errors.New("seal: not a sealed secret of this format")
)

// Receiver is a computer to seal to: its id and its sealing key, as CheckKey checked them together.
type Receiver struct {
	ID  string
	Key *rsa.PublicKey
}

// CheckKey checks a computer's sealing key as it gave it, signed: computer is its id as the state the caller verified
// names it, computerKey its public key (PKIX DER), whose SHA-256 must be that id; the signature its, over
// agentproto.SealKeyDigest, signed no longer ago than agentproto.SealKeyMaxAge and no more than
// agentproto.SealKeyAhead after now; the key RSA-2048 with the exponent 65537. It gives the receiver to seal to.
func CheckKey(computer string, computerKey []byte, k agentproto.SealKey, now time.Time) (Receiver, error) {
	signer, err := computerPublic(computer, computerKey)
	if err != nil {
		return Receiver{}, err
	}
	at, ok := agentproto.ParseWireGuardTime(k.SignedAt)
	switch {
	case !ok:
		return Receiver{}, fmt.Errorf("seal: a sealing key's time %.40q", k.SignedAt)
	case at.After(now.Add(agentproto.SealKeyAhead)):
		return Receiver{}, fmt.Errorf("seal: a sealing key signed ahead, at %s", k.SignedAt)
	case now.Sub(at) > agentproto.SealKeyMaxAge:
		return Receiver{}, fmt.Errorf("seal: a sealing key signed at %s, longer ago than %s", k.SignedAt, agentproto.SealKeyMaxAge)
	}
	d := agentproto.SealKeyDigest(computer, k.Key, k.SignedAt)
	if !ecdsa.VerifyASN1(signer, d[:], k.Signature) {
		return Receiver{}, errors.New("seal: the sealing key's signature doesn't check with the computer's key")
	}
	der, err := base64.StdEncoding.Strict().DecodeString(k.Key)
	if err != nil || base64.StdEncoding.EncodeToString(der) != k.Key {
		return Receiver{}, errors.New("seal: a sealing key not in standard base64")
	}
	pub, err := KeyOf(der)
	if err != nil {
		return Receiver{}, err
	}
	return Receiver{computer, pub}, nil
}

// KeyOf is a sealing key's public key from its PKIX DER: RSA-2048 with the exponent 65537 alone.
func KeyOf(der []byte) (*rsa.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("seal: a sealing key: %w", err)
	}
	r, ok := pub.(*rsa.PublicKey)
	if !ok || r.N.BitLen() != KeyBits || r.E != 65537 {
		return nil, errors.New("seal: a sealing key isn't RSA-2048 with the exponent 65537")
	}
	return r, nil
}

// computerPublic is a computer's ECDSA P-256 key, its PKIX DER's SHA-256 its id.
func computerPublic(id string, der []byte) (*ecdsa.PublicKey, error) {
	if !idRe.MatchString(id) || agentproto.ID(der) != id {
		return nil, errors.New("seal: the computer's key isn't the one of its id")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("seal: the computer's key: %w", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("seal: the computer's key isn't ECDSA P-256")
	}
	return ec, nil
}

// header is what the AES-GCM ciphertext is bound to: who sealed it, to whom, for what.
func header(sealer, receiver, purpose, job string) []byte {
	return []byte(agentproto.SealedPrefix + sealer + "\x00" + receiver + "\x00" + purpose + "\x00" + job)
}

// blobHash is the SHA-256 of the whole blob the signature covers: the wrapped key, the nonce and the ciphertext,
// each after its length.
func blobHash(key, nonce, data []byte) [32]byte {
	h := sha256.New()
	for _, p := range [][]byte{key, nonce, data} {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(p))))
		h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Seal seals a secret to the receiver (as CheckKey gave it) for a purpose and a job; sealerKey is the sealing
// computer's public key (PKIX DER), sign its signing of a SHA-256 digest (ASN.1).
func Seal(to Receiver, sealerKey []byte, sign func(digest []byte) ([]byte, error), purpose, job string,
	secret []byte) (Sealed, error) {
	receiver := to.ID
	switch {
	case to.Key == nil || to.Key.N.BitLen() != KeyBits || to.Key.E != 65537:
		return Sealed{}, errors.New("seal: the receiver's key isn't a sealing key")
	case !idRe.MatchString(receiver):
		return Sealed{}, errors.New("seal: the receiver isn't a computer's id")
	case !purposeRe.MatchString(purpose):
		return Sealed{}, fmt.Errorf("seal: a purpose %.70q", purpose)
	case !jobRe.MatchString(job):
		return Sealed{}, fmt.Errorf("seal: a job %.140q", job)
	case len(secret) > MaxSecret:
		return Sealed{}, fmt.Errorf("seal: a secret of %d bytes, more than %d", len(secret), MaxSecret)
	}
	if _, err := computerPublic(agentproto.ID(sealerKey), sealerKey); err != nil {
		return Sealed{}, err
	}
	s := Sealed{Format: Format, Sealer: agentproto.ID(sealerKey), SealerKey: sealerKey, Receiver: receiver, Purpose: purpose, Job: job}
	aesKey := make([]byte, 32)
	rand.Read(aesKey)
	gcm, err := newGCM(aesKey)
	if err != nil {
		return Sealed{}, err
	}
	s.Nonce = make([]byte, gcm.NonceSize())
	rand.Read(s.Nonce)
	s.Data = gcm.Seal(nil, s.Nonce, secret, header(s.Sealer, receiver, purpose, job))
	if s.Key, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, to.Key, aesKey, nil); err != nil {
		return Sealed{}, fmt.Errorf("seal: wrapping the key: %w", err)
	}
	d := agentproto.SealedDigest(s.Sealer, receiver, purpose, job, blobHash(s.Key, s.Nonce, s.Data))
	if s.Signature, err = sign(d[:]); err != nil {
		return Sealed{}, fmt.Errorf("seal: signing: %w", err)
	}
	return s, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Open opens a secret sealed to this computer (me, its id) for the purpose and the job the caller expects: trusted
// says whether a sealer is a computer of the state the caller verified; decrypt is the sealing key's (RSA-OAEP,
// SHA-256, in the TPM). Nothing is decrypted before the sealer's signature checks.
func Open(s Sealed, me, purpose, job string, trusted func(sealer string) bool, decrypt func([]byte) ([]byte, error)) ([]byte, error) {
	if s.Format != Format || len(s.Key) != KeyBits/8 || len(s.Nonce) != 12 || len(s.Data) < 16 || len(s.Data) > MaxSecret+16 {
		return nil, ErrBadInput
	}
	if s.Receiver != me || s.Purpose != purpose || s.Job != job || !purposeRe.MatchString(purpose) || !jobRe.MatchString(job) {
		return nil, ErrNotOurs
	}
	signer, err := computerPublic(s.Sealer, s.SealerKey)
	if err != nil || trusted == nil || !trusted(s.Sealer) {
		return nil, ErrSealer
	}
	d := agentproto.SealedDigest(s.Sealer, s.Receiver, s.Purpose, s.Job, blobHash(s.Key, s.Nonce, s.Data))
	if !ecdsa.VerifyASN1(signer, d[:], s.Signature) {
		return nil, ErrSealer
	}
	aesKey, err := decrypt(s.Key)
	if err != nil || len(aesKey) != 32 {
		return nil, ErrDamaged
	}
	gcm, err := newGCM(aesKey)
	if err != nil {
		return nil, ErrDamaged
	}
	secret, err := gcm.Open(nil, s.Nonce, s.Data, header(s.Sealer, s.Receiver, s.Purpose, s.Job))
	if err != nil {
		return nil, ErrDamaged
	}
	return secret, nil
}
