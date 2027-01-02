package seal

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
)

type computer struct {
	key  *ecdsa.PrivateKey
	spki []byte
	id   string
}

func newComputer(t *testing.T) computer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return computer{k, spki, agentproto.ID(spki)}
}

func (c computer) sign(d []byte) ([]byte, error) { return ecdsa.SignASN1(rand.Reader, c.key, d) }

var sealKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, KeyBits)
	if err != nil {
		panic(err)
	}
	return k
}()

func decryptWith(k *rsa.PrivateKey) func([]byte) ([]byte, error) {
	return func(c []byte) ([]byte, error) { return rsa.DecryptOAEP(sha256.New(), nil, k, c, nil) }
}

// A secret sealed by one computer to another opens there, for its purpose and job, once: as JSON too. Anything else
// is refused, the receiver's key never asked before the sealer's signature checks.
func TestSealOpen(t *testing.T) {
	a, b := newComputer(t), newComputer(t)
	secret := []byte("twenty bytes secret!")
	s, err := Seal(Receiver{b.id, &sealKey.PublicKey}, a.spki, a.sign, "second-factor", "enrol-1", secret)
	if err != nil {
		t.Fatal(err)
	}
	if s.Sealer != a.id || s.Receiver != b.id || len(s.Key) != 256 || bytes.Contains(s.Data, secret) {
		t.Fatalf("sealed: %+v", s)
	}
	trusted := func(id string) bool { return id == a.id }
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var back Sealed
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if got, err := Open(back, b.id, "second-factor", "enrol-1", trusted, decryptWith(sealKey)); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("opened: %q %v", got, err)
	}
	never := func([]byte) ([]byte, error) { t.Fatal("decrypted before the checks"); return nil, nil }
	change := func(f func(*Sealed)) Sealed {
		c := s
		c.Key, c.Nonce, c.Data, c.Signature, c.SealerKey = bytes.Clone(s.Key), bytes.Clone(s.Nonce), bytes.Clone(s.Data),
			bytes.Clone(s.Signature), bytes.Clone(s.SealerKey)
		f(&c)
		return c
	}
	for _, c := range []struct {
		name          string
		s             Sealed
		me, purp, job string
		trusted       func(string) bool
		want          error
	}{
		{"another receiver", s, a.id, "second-factor", "enrol-1", trusted, ErrNotOurs},
		{"another purpose", s, b.id, "script:x", "enrol-1", trusted, ErrNotOurs},
		{"another job", s, b.id, "second-factor", "enrol-2", trusted, ErrNotOurs},
		{"a sealer not of the state", s, b.id, "second-factor", "enrol-1", func(string) bool { return false }, ErrSealer},
		{"no state given", s, b.id, "second-factor", "enrol-1", nil, ErrSealer},
		{"the purpose changed in it", change(func(c *Sealed) { c.Purpose = "script:x" }), b.id, "script:x", "enrol-1", trusted, ErrSealer},
		{"the job changed in it", change(func(c *Sealed) { c.Job = "enrol-2" }), b.id, "second-factor", "enrol-2", trusted, ErrSealer},
		{"the receiver changed in it", change(func(c *Sealed) { c.Receiver = a.id }), a.id, "second-factor", "enrol-1", trusted, ErrSealer},
		{"its data changed", change(func(c *Sealed) { c.Data[0] ^= 1 }), b.id, "second-factor", "enrol-1", trusted, ErrSealer},
		{"its key changed", change(func(c *Sealed) { c.Key[0] ^= 1 }), b.id, "second-factor", "enrol-1", trusted, ErrSealer},
		{"its nonce changed", change(func(c *Sealed) { c.Nonce[0] ^= 1 }), b.id, "second-factor", "enrol-1", trusted, ErrSealer},
		{"another sealer's key", change(func(c *Sealed) { c.SealerKey = b.spki }), b.id, "second-factor", "enrol-1", trusted, ErrSealer},
		{"another format", change(func(c *Sealed) { c.Format = 2 }), b.id, "second-factor", "enrol-1", trusted, ErrBadInput},
		{"a short key", change(func(c *Sealed) { c.Key = c.Key[:128] }), b.id, "second-factor", "enrol-1", trusted, ErrBadInput},
		{"a short nonce", change(func(c *Sealed) { c.Nonce = c.Nonce[:8] }), b.id, "second-factor", "enrol-1", trusted, ErrBadInput},
		{"no data", change(func(c *Sealed) { c.Data = nil }), b.id, "second-factor", "enrol-1", trusted, ErrBadInput},
	} {
		if _, err := Open(c.s, c.me, c.purp, c.job, c.trusted, never); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// Another computer of the state signing a's blob as its own: its signature checks, the ciphertext's header doesn't
	stolen := change(func(c *Sealed) {
		c.Sealer, c.SealerKey = b.id, b.spki
		d := agentproto.SealedDigest(c.Sealer, c.Receiver, c.Purpose, c.Job, blobHash(c.Key, c.Nonce, c.Data))
		c.Signature, _ = b.sign(d[:])
	})
	if _, err := Open(stolen, b.id, "second-factor", "enrol-1", func(string) bool { return true }, decryptWith(sealKey)); !errors.Is(err, ErrDamaged) {
		t.Fatalf("another's blob signed again: %v", err)
	}
	// Another computer's key passed off as the sealer's, its signature its own: the key isn't the id's
	posed := change(func(c *Sealed) {
		c.SealerKey = b.spki
		d := agentproto.SealedDigest(c.Sealer, c.Receiver, c.Purpose, c.Job, blobHash(c.Key, c.Nonce, c.Data))
		c.Signature, _ = b.sign(d[:])
	})
	if _, err := Open(posed, b.id, "second-factor", "enrol-1", trusted, never); !errors.Is(err, ErrSealer) {
		t.Fatalf("another's key as the sealer's: %v", err)
	}
	// Sealed with AES-128 (a key of 16 bytes wrapped), signed: refused, only AES-256's opens
	short := func() Sealed {
		k16 := bytes.Repeat([]byte{9}, 16)
		gcm, _ := newGCM(k16)
		c := Sealed{Format: Format, Sealer: a.id, SealerKey: a.spki, Receiver: b.id, Purpose: "second-factor", Job: "enrol-1",
			Nonce: make([]byte, 12)}
		c.Data = gcm.Seal(nil, c.Nonce, secret, header(c.Sealer, c.Receiver, c.Purpose, c.Job))
		c.Key, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, &sealKey.PublicKey, k16, nil)
		d := agentproto.SealedDigest(c.Sealer, c.Receiver, c.Purpose, c.Job, blobHash(c.Key, c.Nonce, c.Data))
		c.Signature, _ = a.sign(d[:])
		return c
	}()
	if _, err := Open(short, b.id, "second-factor", "enrol-1", trusted, decryptWith(sealKey)); !errors.Is(err, ErrDamaged) {
		t.Fatalf("AES-128: %v", err)
	}
	// Another sealing key's: doesn't open
	other, _ := rsa.GenerateKey(rand.Reader, KeyBits)
	if _, err := Open(s, b.id, "second-factor", "enrol-1", trusted, decryptWith(other)); !errors.Is(err, ErrDamaged) {
		t.Fatalf("another sealing key: %v", err)
	}
	if _, err := Open(s, b.id, "second-factor", "enrol-1", trusted, func([]byte) ([]byte, error) { return make([]byte, 16), nil }); !errors.Is(err, ErrDamaged) {
		t.Fatalf("a key not AES-256's: %v", err)
	}
	// Sealed twice: other bytes each time
	s2, _ := Seal(Receiver{b.id, &sealKey.PublicKey}, a.spki, a.sign, "second-factor", "enrol-1", secret)
	if bytes.Equal(s2.Key, s.Key) || bytes.Equal(s2.Nonce, s.Nonce) || bytes.Equal(s2.Data, s.Data) {
		t.Fatal("sealed twice, the same bytes")
	}
	// An empty secret, and the most
	for _, n := range []int{0, MaxSecret} {
		big := bytes.Repeat([]byte{7}, n)
		s, err := Seal(Receiver{b.id, &sealKey.PublicKey}, a.spki, a.sign, "script:big", strings.Repeat("ab", 32), big)
		if err != nil {
			t.Fatal(n, err)
		}
		if got, err := Open(s, b.id, "script:big", strings.Repeat("ab", 32), trusted, decryptWith(sealKey)); err != nil || !bytes.Equal(got, big) {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
}

// Seal refuses what isn't a sealing key, a receiver, a purpose, a job or a computer's key; and a signer's failure.
func TestSealRefuses(t *testing.T) {
	a, b := newComputer(t), newComputer(t)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	e3 := &rsa.PublicKey{N: sealKey.N, E: 3}
	rsaSPKI, _ := x509.MarshalPKIXPublicKey(&sealKey.PublicKey)
	for _, c := range []struct {
		name          string
		to            *rsa.PublicKey
		receiver      string
		sealer        []byte
		purpose, job  string
		secret        []byte
		sign          func([]byte) ([]byte, error)
		wantSubstring string
	}{
		{"no key", nil, b.id, a.spki, "p", "j", nil, a.sign, "sealing key"},
		{"RSA-1024", &small.PublicKey, b.id, a.spki, "p", "j", nil, a.sign, "sealing key"},
		{"e 3", e3, b.id, a.spki, "p", "j", nil, a.sign, "sealing key"},
		{"a receiver in capitals", &sealKey.PublicKey, strings.ToUpper(b.id), a.spki, "p", "j", nil, a.sign, "receiver"},
		{"a purpose in capitals", &sealKey.PublicKey, b.id, a.spki, "Script", "j", nil, a.sign, "purpose"},
		{"a purpose with a space", &sealKey.PublicKey, b.id, a.spki, "script: x", "j", nil, a.sign, "purpose"},
		{"no job", &sealKey.PublicKey, b.id, a.spki, "p", "", nil, a.sign, "job"},
		{"a job with a NUL", &sealKey.PublicKey, b.id, a.spki, "p", "j\x00k", nil, a.sign, "job"},
		{"too big", &sealKey.PublicKey, b.id, a.spki, "p", "j", make([]byte, MaxSecret+1), a.sign, "bytes"},
		{"an RSA sealer", &sealKey.PublicKey, b.id, rsaSPKI, "p", "j", nil, a.sign, "ECDSA"},
		{"the signer fails", &sealKey.PublicKey, b.id, a.spki, "p", "j", nil, func([]byte) ([]byte, error) { return nil, errors.New("TPM busy") }, "TPM busy"},
	} {
		if _, err := Seal(Receiver{c.receiver, c.to}, c.sealer, c.sign, c.purpose, c.job, c.secret); err == nil || !strings.Contains(err.Error(), c.wantSubstring) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// A sealing key checks with its computer's key and id, in its time, RSA-2048 with 65537; nothing else.
func TestCheckKey(t *testing.T) {
	a, b := newComputer(t), newComputer(t)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	der, _ := x509.MarshalPKIXPublicKey(&sealKey.PublicKey)
	give := func(c computer, der []byte, at time.Time) agentproto.SealKey {
		k := agentproto.SealKey{Key: base64.StdEncoding.EncodeToString(der), SignedAt: at.UTC().Format(agentproto.WireGuardTimeFormat)}
		d := agentproto.SealKeyDigest(c.id, k.Key, k.SignedAt)
		k.Signature, _ = c.sign(d[:])
		return k
	}
	k := give(a, der, now.Add(-time.Hour))
	if r, err := CheckKey(a.id, a.spki, k, now); err != nil || r.ID != a.id || !r.Key.Equal(&sealKey.PublicKey) {
		t.Fatalf("the key: %v", err)
	}
	for _, d := range []time.Duration{agentproto.SealKeyMaxAge, -agentproto.SealKeyAhead} {
		if _, err := CheckKey(a.id, a.spki, give(a, der, now.Add(-d)), now); err != nil {
			t.Errorf("signed %s before: %v", d, err)
		}
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	smallDER, _ := x509.MarshalPKIXPublicKey(&small.PublicKey)
	e3DER, _ := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: sealKey.N, E: 3})
	urlKey := k
	urlKey.Key = urlKey.Key[:40] + "\n" + urlKey.Key[40:] // the decoder skips it: not as written
	d := agentproto.SealKeyDigest(a.id, urlKey.Key, urlKey.SignedAt)
	urlKey.Signature, _ = a.sign(d[:])
	badTime := k // signed as written, in another zone: the time's form alone refuses it
	badTime.SignedAt = now.Add(-time.Hour).In(time.FixedZone("CET", 3600)).Format(time.RFC3339)
	d = agentproto.SealKeyDigest(a.id, badTime.Key, badTime.SignedAt)
	badTime.Signature, _ = a.sign(d[:])
	for _, c := range []struct {
		name string
		id   string
		spki []byte
		k    agentproto.SealKey
	}{
		{"another computer's id", b.id, a.spki, k},
		{"another computer's key for the id", a.id, b.spki, k},
		{"signed by another computer", a.id, a.spki, give(b, der, now.Add(-time.Hour))},
		{"another computer's key, signing for the id", a.id, b.spki, func() agentproto.SealKey {
			k := agentproto.SealKey{Key: base64.StdEncoding.EncodeToString(der), SignedAt: now.Format(agentproto.WireGuardTimeFormat)}
			d := agentproto.SealKeyDigest(a.id, k.Key, k.SignedAt)
			k.Signature, _ = b.sign(d[:])
			return k
		}()},
		{"too old", a.id, a.spki, give(a, der, now.Add(-agentproto.SealKeyMaxAge-time.Second))},
		{"ahead", a.id, a.spki, give(a, der, now.Add(agentproto.SealKeyAhead+time.Second))},
		{"its time written otherwise", a.id, a.spki, badTime},
		{"RSA-1024", a.id, a.spki, give(a, smallDER, now)},
		{"e 3", a.id, a.spki, give(a, e3DER, now)},
		{"an ECDSA key", a.id, a.spki, give(a, a.spki, now)},
		{"a newline in its base64", a.id, a.spki, urlKey},
		{"its signature cut", a.id, a.spki, agentproto.SealKey{Key: k.Key, SignedAt: k.SignedAt, Signature: k.Signature[:10]}},
	} {
		if _, err := CheckKey(c.id, c.spki, c.k, now); err == nil {
			t.Errorf("%s: taken", c.name)
		}
	}
}
