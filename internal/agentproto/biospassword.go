package agentproto

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Each computer's own BIOS password (v1.4, part 33c; decided 2026-12-19, docs/v1.4.md "Drivers and BIOS"): the agent
// makes it, sends it to the server before the library's item bios-password sets it, and gives the server the one the
// BIOS took. The server keeps them with the computer's equipment record; its poll's answer names the current one's
// id, and the agent gives its current one again when the server's differs. The newer one stays (decided 2026-12-19):
// a disk restored from a backup gives the agent an older one than its BIOS has (a BIOS isn't in a disk's backup), a
// server restored gives the server an older one.

// BIOSPasswordLetters are the letters a password is made of: lowercase, on the same keys in QWERTY, QWERTZ and AZERTY,
// none easily misread (no a, i, l, m, o, q, w, y, z), no digits (AZERTY types them with Shift).
const BIOSPasswordLetters = "bcdefghjknprstuvx"

// BIOSPasswordLength is a password's length: within older ThinkPads' limit of 12.
const BIOSPasswordLength = 12

var biosPasswordIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// BIOSPassword is a password with its id (random, not from the password).
type BIOSPassword struct {
	ID       string `json:"id"`
	Password string `json:"password"`
	// Taken is when the BIOS took it, by the computer's clock: a current one's, which the newer one wins by
	Taken time.Time `json:"taken,omitzero"`
}

// Valid says whether a password is one an agent makes.
func (p BIOSPassword) Valid() bool {
	if !biosPasswordIDRe.MatchString(p.ID) || len(p.Password) != BIOSPasswordLength {
		return false
	}
	for _, r := range p.Password {
		if !strings.ContainsRune(BIOSPasswordLetters, r) {
			return false
		}
	}
	return true
}

// NewBIOSPassword makes a password and its id from the system's random source.
func NewBIOSPassword() (BIOSPassword, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return BIOSPassword{}, err
	}
	var b strings.Builder
	for b.Len() < BIOSPasswordLength {
		var c [1]byte
		if _, err := rand.Read(c[:]); err != nil {
			return BIOSPassword{}, err
		}
		// Only bytes below the largest multiple of the letters' count: each letter as likely as the others
		if n := len(BIOSPasswordLetters); int(c[0]) < 256/n*n {
			b.WriteByte(BIOSPasswordLetters[int(c[0])%n])
		}
	}
	return BIOSPassword{ID: hex.EncodeToString(id), Password: b.String()}, nil
}

// BIOSPasswordSend is what the agent sends the server (POST bios-password).
type BIOSPasswordSend struct {
	// Current is the one the BIOS has, with when it took it: given once the BIOS took it (the pending one), and
	// again when the server's current one's id differs
	Current *BIOSPassword `json:"current,omitzero"`
	// Pending is a new one, sent before it is set
	Pending *BIOSPassword `json:"pending,omitzero"`
	// Ask: the agent holds no current one (a computer enrolled again): the server gives it its record's
	Ask bool `json:"ask,omitzero"`
	// Problem is why the library's item can't set the computer's own one (one of BIOSPasswordProblems), "" none
	// now; nil, not said (v1.4, part 33c-4)
	Problem *string `json:"problem,omitzero"`
}

// BIOSPasswordProblems are why the library's item bios-password can't set the computer's own one, as the panel
// shows them: lenovo-first, a Lenovo without a supervisor password, whose first one a person sets by hand (the
// company's temporary one, which the item then changes); unknown, the BIOS has a password the agent doesn't hold
// and the item names no company's one; refused, the BIOS refused every one the agent holds and the company's (another
// one set by hand, or locked after wrong tries until a restart); maker, not a Dell, Lenovo or HP, or a BIOS without
// its maker's interface (set by hand); removed, a Dell's or an HP's removed for a BIOS update and not set again yet
// (the computer's own set after the restart, part 33d-3a; said since part 33d-3c).
var BIOSPasswordProblems = []string{"lenovo-first", "unknown", "refused", "maker", "removed"}

// ValidBIOSPasswordProblem says whether a problem is one of BIOSPasswordProblems, or "" (none).
func ValidBIOSPasswordProblem(p string) bool {
	return p == "" || slices.Contains(BIOSPasswordProblems, p)
}

// BIOSPasswordAnswer is the server's answer: the ids it holds now ("" none), and, when the agent asked holding none or
// gave an older one, its record's current and pending one, which the agent keeps in place of its own (a pending one's
// outcome not known: the item tries both in turn). GivenOther, GivenPendingOther: another computer gave the server
// that one (a computer enrolled again, an administrator having given it its record): the item changes it to a new one
// (part 33c-4); one the computer gave itself (its disk restored) stays.
type BIOSPasswordAnswer struct {
	Current           string        `json:"current"`
	Pending           string        `json:"pending"`
	Given             *BIOSPassword `json:"given,omitzero"`
	GivenPending      *BIOSPassword `json:"given_pending,omitzero"`
	GivenOther        bool          `json:"given_other,omitzero"`
	GivenPendingOther bool          `json:"given_pending_other,omitzero"`
}
