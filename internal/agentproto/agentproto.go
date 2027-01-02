// Package agentproto is what wmanager-agent and wmanager-server agree on to talk (docs/agent.md): the computer's id,
// the enrollment token's hash, what the computer's key signs, and the header that carries the signature. Both sides
// use this package, so they can't drift apart.
package agentproto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/lechup/wmanager/internal/serveraddr"
	"github.com/lechup/wmanager/verify"
)

// Prefix is where the agent's calls are on the server.
const Prefix = "/api/agent/v1/"

// The prefixes of what a computer's key signs: each use its own, so a signature made for one can't pass for another.
const (
	EnrollPrefix    = "wmanager-agent enroll v1\x00"
	RequestPrefix   = "wmanager-agent request v1\x00"
	WireGuardPrefix = "wmanager-agent wireguard key v1\x00"
	SealKeyPrefix   = "wmanager-agent sealing key v1\x00"
	SealedPrefix    = "wmanager-agent sealed v1\x00"
)

// CompanyClosed is the server's error (403) for a request of a computer whose company is closed (v1.3, requirement
// 26c): the agent keeps its last signed state and asks again later, the company maybe opened again.
const CompanyClosed = "the computer's company is closed"

// TimeFormat is how a request writes its time: RFC 3339 with nanoseconds, in UTC.
const TimeFormat = "2006-01-02T15:04:05.000000000Z07:00"

// NormalToken is a token as typed: case, dashes and spaces don't matter.
func NormalToken(token string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(token)))
}

// TokenHash is the hash a token is kept as on the server, and the one an enrollment's proof names (hex).
func TokenHash(token string) [32]byte {
	return sha256.Sum256([]byte("wmanager enrollment token\x00" + NormalToken(token)))
}

// ID is a computer's id: the SHA-256 of its public key (SPKI, DER), in lower-case hex.
func ID(spki []byte) string {
	h := sha256.Sum256(spki)
	return hex.EncodeToString(h[:])
}

// EnrollDigest is what a computer's key signs to enroll: on this server, with this token, as this computer, named so,
// at this time (as the request writes it).
func EnrollDigest(server, tokenHashHex, id, name, at string) [32]byte {
	return sha256.Sum256([]byte(EnrollPrefix + server + "\x00" + tokenHashHex + "\x00" + id + "\x00" + name + "\x00" + at))
}

// RequestDigest is what a computer's key signs for a request: to this server, this request, at this time (as the
// request writes it), with this body.
func RequestDigest(server, method, pathQuery, at string, body []byte) [32]byte {
	b := sha256.Sum256(body)
	return sha256.Sum256([]byte(RequestPrefix + server + "\x00" + method + "\x00" + pathQuery + "\x00" + at + "\x00" +
		hex.EncodeToString(b[:])))
}

// WireGuardDigest is what a computer's key signs for a WireGuard tunnel's public key (v1.1, requirement 40; decided
// 2026-12-03): this tunnel's key of this computer (its id) is this one, at this time (WireGuardTimeFormat). The
// server only passes it on; wmanager-sign checks it with the computer's key, whose id the administrator's signed
// state names, before it prints the key for the VPN server. The time bounds how long a key the computer had before a
// new one can be passed off as its key (WireGuardMaxAge): the agent signs its keys again every WireGuardResign.
func WireGuardDigest(computer, tunnel, key, signedAt string) [32]byte {
	return sha256.Sum256([]byte(WireGuardPrefix + computer + "\x00" + tunnel + "\x00" + key + "\x00" + signedAt))
}

// How a WireGuard key's signature writes its time: RFC 3339 to the second, in UTC.
const WireGuardTimeFormat = "2006-01-02T15:04:05Z"

// ParseWireGuardTime reads a WireGuard key's signing time, strictly: only as WireGuardTimeFormat writes it, so the
// text signed is the one the server keeps and gives again.
func ParseWireGuardTime(s string) (time.Time, bool) {
	t, err := time.Parse(WireGuardTimeFormat, s)
	if err != nil || t.Format(WireGuardTimeFormat) != s {
		return time.Time{}, false
	}
	return t, true
}

// The times of a WireGuard key's signature: the agent signs its keys again at least this often, wmanager-sign
// prints none signed longer ago than WireGuardMaxAge, and neither the server nor wmanager-sign takes one signed more
// than WireGuardAhead after their own time.
const (
	WireGuardResign = 20 * time.Hour
	WireGuardMaxAge = 7 * 24 * time.Hour
	WireGuardAhead  = 5 * time.Minute
)

// MaxWireGuardKeys is how many tunnels' keys a computer gives at most.
const MaxWireGuardKeys = 64

// WireGuardKeyForm is a WireGuard key: 32 bytes in canonical base64 (the last character before the "=" carries no
// bits that aren't the key's, as wg reads it).
const WireGuardKeyForm = `^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`

// A tunnel's name as lib\WireGuard.ps1 takes it, and a WireGuard key.
var (
	tunnelRe       = regexp.MustCompile(`^[A-Za-z0-9_=+.-]{1,32}$`)
	wireGuardKeyRe = regexp.MustCompile(WireGuardKeyForm)
)

// ValidTunnel says whether a name is a WireGuard tunnel's, as the payload names them.
func ValidTunnel(name string) bool { return tunnelRe.MatchString(name) }

// ValidWireGuardKey says whether a text is a WireGuard key.
func ValidWireGuardKey(key string) bool { return wireGuardKeyRe.MatchString(key) }

// WireGuardKey is a WireGuard tunnel's public key as a computer gives it, with the time it signed it and the
// computer's key's signature of WireGuardDigest (ASN.1; base64 in JSON).
type WireGuardKey struct {
	Tunnel    string `json:"tunnel"`
	Key       string `json:"key"`
	SignedAt  string `json:"signed_at"`
	Signature []byte `json:"signature"`
}

// SealKeyDigest is what a computer's key signs for its sealing key (v1.5, part 45a; docs/agent.md, "The sealing
// keys"): this computer's (its id) sealing key is this one (its public key, PKIX DER in standard base64), at this
// time (WireGuardTimeFormat). The server only passes it on; whoever seals a secret to it checks it with the
// computer's key, whose id the state it verified names (package seal).
func SealKeyDigest(computer, key, signedAt string) [32]byte {
	return sha256.Sum256([]byte(SealKeyPrefix + computer + "\x00" + key + "\x00" + signedAt))
}

// SealedDigest is what the sealing computer's key signs for a sealed secret: this computer (sealer) sealed it to that
// one (receiver), for this purpose and this job (its hash, or what stands for it), and this is the whole blob (its
// SHA-256, package seal's).
func SealedDigest(sealer, receiver, purpose, job string, blob [32]byte) [32]byte {
	return sha256.Sum256([]byte(SealedPrefix + sealer + "\x00" + receiver + "\x00" + purpose + "\x00" + job + "\x00" +
		hex.EncodeToString(blob[:])))
}

// SealKey is a computer's sealing key as it gives it, signed (SealKeyDigest): its public key, PKIX DER in standard
// base64, and when it was signed (WireGuardTimeFormat).
type SealKey struct {
	Key       string `json:"key"`
	SignedAt  string `json:"signed_at"`
	Signature []byte `json:"signature"`
}

// The times of a sealing key's signature, as a WireGuard key's: the agent signs it again at least this often; whoever
// seals takes none signed longer ago than SealKeyMaxAge, nor more than SealKeyAhead after its own time.
const (
	SealKeyResign = 20 * time.Hour
	SealKeyMaxAge = 7 * 24 * time.Hour
	SealKeyAhead  = 5 * time.Minute
)

// SignedSealKey is a computer's sealing key as the server passes it on (v1.5, part 45a-3): the computer's id and its
// public key (PKIX DER, whose SHA-256 the id is), and the sealing key as it gave it. All of it is the server's word:
// whoever seals checks it (seal.CheckKey) against the id the state it verified names.
type SignedSealKey struct {
	Computer    string `json:"computer"`
	ComputerKey []byte `json:"computer_key"`
	SealKey
}

// MaxSealKeys is the most computers whose sealing keys an agent asks for at once.
const MaxSealKeys = 256

// Authorization is the header of a signed request.
func Authorization(id, at string, sig []byte) string {
	return "WM-Agent id=" + id + ", time=" + at + ", sig=" + base64.StdEncoding.EncodeToString(sig)
}

// ParseAuthorization reads the header of a signed request, strictly.
func ParseAuthorization(h string) (id, at string, sig []byte, ok bool) {
	rest, found := strings.CutPrefix(h, "WM-Agent ")
	if !found {
		return "", "", nil, false
	}
	var sigText string
	seen := map[string]bool{}
	for _, part := range strings.Split(rest, ",") {
		k, v, found := strings.Cut(strings.TrimSpace(part), "=")
		if !found || seen[k] {
			return "", "", nil, false
		}
		seen[k] = true
		switch k {
		case "id":
			id = v
		case "time":
			at = v
		case "sig":
			sigText = v
		default:
			return "", "", nil, false
		}
	}
	sig, err := base64.StdEncoding.DecodeString(sigText)
	if err != nil || len(id) != 64 || at == "" || len(sig) == 0 || len(sig) > 80 {
		return "", "", nil, false
	}
	return id, at, sig, true
}

// TagType is an installer's tag's type.
const TagType = "wmanager-installer"

// MaxTokenLength is the longest enrollment token a tag carries (a token is 25 characters in groups of 5).
const MaxTokenLength = 64

// Tag is what an installer carries in its tag (internal/certtag), written by the server: its address, an enrollment
// token, and the company it enrolls in, with its admin chain as the server held it. Anyone can tag a file, so the
// agent trusts nothing in it but by the fingerprint typed at the computer, which the chain must match.
type Tag struct {
	Format  int             `json:"format"` // 1
	Type    string          `json:"type"`   // TagType
	Server  string          `json:"server"` // https://host[:port]
	Token   string          `json:"token"`
	Company string          `json:"company"` // the server's id of the company
	Name    string          `json:"name"`    // its name on the server
	Lists   []verify.Signed `json:"lists"`   // its admin lists, from the first
}

// ParseTag reads a tag strictly: exactly its members, of format 1, its server's address in the one form proofs
// sign it, a token and a company that look like theirs, and at least one admin list (checked by the agent against
// the fingerprint, not here).
func ParseTag(b []byte) (*Tag, error) {
	var t Tag
	if err := json.Unmarshal(b, &t, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("the installer's tag: %w", err)
	}
	switch {
	case t.Format != 1 || t.Type != TagType:
		return nil, fmt.Errorf("the installer's tag is not one of wmanager's (format %d, type %q)", t.Format, t.Type)
	case t.Token == "" || len(t.Token) > MaxTokenLength:
		return nil, errors.New("the installer's tag has no token")
	case len(t.Company) != 36:
		return nil, errors.New("the installer's tag names no company")
	case len(t.Lists) == 0:
		return nil, errors.New("the installer's tag has no admin list")
	}
	if s, err := serveraddr.Normalize(t.Server); err != nil || s != t.Server {
		return nil, fmt.Errorf("the installer's tag names no server's address (%q)", t.Server)
	}
	return &t, nil
}

// MaxActionFile is the largest file a run of an action approved in advance may leave for the server (the diagnostics
// bundle, decided 2026-11-30).
const MaxActionFile = 50 << 20
