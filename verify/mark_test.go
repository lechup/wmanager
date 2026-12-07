package verify_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
)

// A lost or found mark (v1.2, requirement 30): its form; signed by an administrator's key of the list it names that
// is still in the newest; of the company; the newest by its signing time stands.
func TestMarks(t *testing.T) {
	c := newCompany(t)
	pc := strings.Repeat("cd", 32)
	lost := func() verify.Mark {
		return verify.Mark{Format: 1, Type: "lost", SignedAt: now, Company: c.id(), Computer: pc, Admins: 1, Action: "lock",
			Message: "Zgubiony laptop firmy ACME: zadzwoń +48 600 100 200 (ăâîșț)"}
	}
	ch, err := verify.VerifyChain(c.fingerprint(), c.lists)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ch.VerifyMark(sign(t, c.anna, marshal(t, lost())))
	if err != nil || m.Action != "lock" || m.Computer != pc {
		t.Fatalf("a good lost: %+v %v", m, err)
	}
	found := verify.Mark{Format: 1, Type: "found", SignedAt: now.Add(time.Minute), Company: c.id(), Computer: pc, Admins: 1}
	f, err := ch.VerifyMark(sign(t, c.anna, marshal(t, found)))
	if err != nil || f.Type != "found" || !f.Newer(m) || m.Newer(f) || !m.Newer(nil) {
		t.Fatalf("a good found: %+v %v", f, err)
	}
	// The form
	for name, mod := range map[string]func(*verify.Mark){
		"another action":         func(m *verify.Mark) { m.Action = "explode" },
		"no action":              func(m *verify.Mark) { m.Action = "" },
		"a long message":         func(m *verify.Mark) { m.Message = strings.Repeat("x", verify.MaxMarkMessage+1) },
		"two lines":              func(m *verify.Mark) { m.Message = "call\nus" },
		"a bidi override":        func(m *verify.Mark) { m.Message = "call ‮ su" },
		"space around":           func(m *verify.Mark) { m.Message = " call us" },
		"no computer":            func(m *verify.Mark) { m.Computer = "PC-01" },
		"no admin list":          func(m *verify.Mark) { m.Admins = 0 },
		"a found's action":       func(m *verify.Mark) { m.Type = "found" },
		"a state's type":         func(m *verify.Mark) { m.Type = "state" },
		"a company not hash":     func(m *verify.Mark) { m.Company = "acme" },
		"a fraction of a second": func(m *verify.Mark) { m.SignedAt = m.SignedAt.Add(time.Millisecond) },
		"a variation selector":   func(m *verify.Mark) { m.Message = "call\ufe0f us" },
		"a grapheme joiner":      func(m *verify.Mark) { m.Message = "call\u034f us" },
		"a zero width space":     func(m *verify.Mark) { m.Message = "call\u200b us" },
		"a tab":                  func(m *verify.Mark) { m.Message = "call\tus" },
		"unassigned":             func(m *verify.Mark) { m.Message = "call \U000e0fff" },
	} {
		t.Run(name, func(t *testing.T) {
			x := lost()
			mod(&x)
			if _, err := verify.ParseMark(marshal(t, x)); !errors.Is(err, verify.ErrStatement) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	for _, msg := range []string{"", "Zadzwo\u0144 \u2014 \u201eACME\u201d, e\u0301 \u20ac 5 (\u0219\u021b)"} {
		x := lost()
		x.Message = msg
		if _, err := verify.ParseMark(marshal(t, x)); err != nil {
			t.Fatalf("the message %q: %v", msg, err)
		}
	}
	// Of another company; a key that isn't an administrator's; an admin list not held
	other := newCompany(t)
	x := lost()
	x.Company = other.id()
	if _, err := ch.VerifyMark(sign(t, c.anna, marshal(t, x))); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("of another company: %v", err)
	}
	if _, err := ch.VerifyMark(sign(t, other.anna, marshal(t, lost()))); !errors.Is(err, verify.ErrSignature) {
		t.Fatalf("another company's key: %v", err)
	}
	x = lost()
	x.Admins = 2
	if _, err := ch.VerifyMark(sign(t, c.anna, marshal(t, x))); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("an admin list not held: %v", err)
	}
	if _, err := ch.VerifyMark(sign(t, c.anna, marshal(t, verify.Stop{Format: 1, Type: "stop", SignedAt: now, Company: c.id(),
		Job: nonce(), Computers: []string{pc}}))); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a stop as a mark: %v", err)
	}

	// A new admin list keeping Anna: her mark under list 1 stands. One without her: it ends (signed again under it).
	bob := newKey(t, verify.ES256)
	c.lists = append(c.lists, c.next(c.anna, verify.Administrator{Name: "Anna", Keys: []verify.Key{c.anna.ListKey()}},
		verify.Administrator{Name: "Bob", Keys: []verify.Key{bob.ListKey()}}))
	ch, err = verify.VerifyChain(c.fingerprint(), c.lists)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.VerifyMark(sign(t, c.anna, marshal(t, lost()))); err != nil {
		t.Fatalf("under list 1, Anna still in list 2: %v", err)
	}
	x = lost()
	if _, err := ch.VerifyMark(sign(t, bob, marshal(t, x))); !errors.Is(err, verify.ErrSignature) {
		t.Fatalf("Bob's under list 1, which hadn't him: %v", err)
	}
	c.lists = append(c.lists, c.next(c.anna, verify.Administrator{Name: "Bob", Keys: []verify.Key{bob.ListKey()}}))
	ch, err = verify.VerifyChain(c.fingerprint(), c.lists)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.VerifyMark(sign(t, c.anna, marshal(t, lost()))); !errors.Is(err, verify.ErrSignature) {
		t.Fatalf("Anna's, after a list without her: %v", err)
	}
	x.Admins = 3
	if _, err := ch.VerifyMark(sign(t, bob, marshal(t, x))); err != nil {
		t.Fatalf("signed again by Bob under list 3: %v", err)
	}
	// Anna added again in list 4: her mark under list 1 stays ended (list 3 hadn't her); one under list 4 checks
	c.lists = append(c.lists, c.next(bob, verify.Administrator{Name: "Bob", Keys: []verify.Key{bob.ListKey()}},
		verify.Administrator{Name: "Anna", Keys: []verify.Key{c.anna.ListKey()}}))
	ch, err = verify.VerifyChain(c.fingerprint(), c.lists)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.VerifyMark(sign(t, c.anna, marshal(t, lost()))); !errors.Is(err, verify.ErrSignature) {
		t.Fatalf("Anna's under list 1, after a list without her and one with her again: %v", err)
	}
	x = lost()
	x.Admins = 4
	if _, err := ch.VerifyMark(sign(t, c.anna, marshal(t, x))); err != nil {
		t.Fatalf("Anna's under list 4: %v", err)
	}
}
