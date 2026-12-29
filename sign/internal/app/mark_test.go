package app

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// withEnrolled is withState with OFFICE-03 and OFFICE-07 enrolled on the server (a mark is kept only for a computer
// the company has).
func withEnrolled(t *testing.T) (*world, verify.Computer, verify.Computer) {
	w := setup(t)
	_, id3 := w.srv.EnrollComputer(w.anna.account, w.company, "OFFICE-03")
	_, id7 := w.srv.EnrollComputer(w.anna.account, w.company, "OFFICE-07")
	o3 := verify.Computer{ID: id3, Name: "OFFICE-03", Groups: []string{"office"}}
	o7 := verify.Computer{ID: id7, Name: "OFFICE-07", Groups: []string{"office", "finance"}}
	w.srv.Draft(w.anna.account, w.company, "state", draft([]verify.Computer{o3, o7}, map[string]string{}, "wifi"))
	w.anna.secrets = []string{"pw", "pw"}
	w.anna.must("1\n"+typedID(o3.ID)+"\n"+typedID(o7.ID)+"\nyes\n", "sign", "Acme")
	return w, o3, o7
}

// A lost computer's marks (v1.2, requirement 30): signed from the panel's draft, the computer shown by its name in the
// state verified here with its marks so far and what will happen, the start of its id typed; refused for a computer
// the state doesn't list, a draft not in form, a message the computers don't take, or a time not after its newest.
func TestLostAndFound(t *testing.T) {
	w, o3, o7 := withEnrolled(t)
	srv, acme := w.srv, w.company
	sign := func(computer string) (string, error) { return w.anna.run("1\n"+computer[:8]+"\nyes\n", "sign", "Acme") }

	srv.Draft(w.anna.account, acme, "lost", map[string]any{"computer": o3.ID, "action": "lock", "message": "Call ACME: +48 600 100 200"})
	out, err := sign(o3.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Mark a computer of Acme (", "Computer: OFFICE-03, its id beginning " + o3.ID[:8], "It has no mark yet.",
		"It locks the computer at once", "The message on the recovery screen: Call ACME: +48 600 100 200",
		"The mark of OFFICE-03 (Acme) is signed and with the server"} {
		if !strings.Contains(out, want) {
			t.Errorf("the lost doesn't show %q:\n%s", want, out)
		}
	}
	if ms := srv.Marks(w.anna.account, acme, o3.ID); len(ms) != 1 || ms[0].Action != "lock" || ms[0].Message != "Call ACME: +48 600 100 200" {
		t.Fatalf("the server's marks: %+v", ms)
	}

	// Another computer's id typed: nothing signed, the draft left
	srv.Advance(time.Minute)
	srv.Draft(w.anna.account, acme, "lost", map[string]any{"computer": o3.ID, "action": "wipe", "message": ""})
	if _, err := w.anna.run("1\n"+o7.ID[:8]+"\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "not the start of the id of OFFICE-03") {
		t.Fatalf("another id: %v", err)
	}
	if ms := srv.Marks(w.anna.account, acme, o3.ID); len(ms) != 1 {
		t.Fatalf("signed with another id: %+v", ms)
	}
	out, err = sign(o3.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Marked lost, to be locked, signed ", " by Anna", "It wipes the computer", "No message on the recovery screen."} {
		if !strings.Contains(out, want) {
			t.Errorf("the wipe doesn't show %q:\n%s", want, out)
		}
	}

	// The found
	srv.Advance(time.Minute)
	srv.Draft(w.anna.account, acme, "found", map[string]any{"computer": o3.ID})
	out, err = sign(o3.ID)
	if err != nil || !strings.Contains(out, "End the lost mark of a computer of Acme") || !strings.Contains(out, "Marked lost, to be wiped") ||
		!strings.Contains(out, "It ends the mark") {
		t.Fatalf("the found: %v\n%s", err, out)
	}
	if ms := srv.Marks(w.anna.account, acme, o3.ID); len(ms) != 3 || ms[0].Type != "found" {
		t.Fatalf("the server's marks: %+v", ms)
	}

	// Refused: within the second of the newest; a computer the state doesn't list; a draft not in form; a message
	// the computers don't take
	for name, c := range map[string]struct {
		draft map[string]any
		want  string
	}{
		"the same second":  {map[string]any{"computer": o3.ID}, "OFFICE-03 has a mark signed"},
		"not in the state": {map[string]any{"computer": strings.Repeat("ab", 32)}, "doesn't list"},
		"another member":   {map[string]any{"computer": o3.ID, "action": "lock", "message": "", "reason": "x"}, "isn't one wmanager-sign reads"},
		"a bidi override":  {map[string]any{"computer": o7.ID, "action": "lock", "message": "call \u202esu"}, "Not a mark the computers take"},
	} {
		typ := "lost"
		if _, ok := c.draft["action"]; !ok {
			typ = "found"
		}
		srv.ClearDrafts(acme)
		srv.Draft(w.anna.account, acme, typ, c.draft)
		if out, err := w.anna.run("1\n"+o3.ID[:8]+"\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	if ms := srv.Marks(w.anna.account, acme, ""); len(ms) != 3 {
		t.Fatalf("a refused mark kept: %+v", ms)
	}
}

// An admin list that drops the key of a lost mark's signer ends it: the administrator removing it is offered to sign
// it again, shown with who signed it (the key may have been stolen); a found ended needs nothing.
func TestLostSignedAgain(t *testing.T) {
	w, o3, o7 := withEnrolled(t)
	srv, acme := w.srv, w.company
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv.Draft(w.bob.account, acme, "lost", map[string]any{"computer": o3.ID, "action": "lock", "message": "Call Bob"})
	w.bob.must("1\n"+o3.ID[:8]+"\nyes\n", "sign", "Acme")
	srv.Draft(w.bob.account, acme, "found", map[string]any{"computer": o7.ID})
	w.bob.must("1\n"+o7.ID[:8]+"\nyes\n", "sign", "Acme")
	srv.Advance(time.Minute)
	out := w.anna.must("2\nyes\nno\nyes\n", "admins", "remove", "Acme")
	if !strings.Contains(out, "OFFICE-03 was marked lost, to be locked, signed ") || !strings.Contains(out, "by Bob, whose key a later admin list dropped") ||
		!strings.Contains(out, "The message on the recovery screen: Call Bob") || !strings.Contains(out, "The mark of OFFICE-03 (Acme) is signed") ||
		strings.Contains(out, "OFFICE-07 was marked") {
		t.Fatalf("signed again:\n%s", out)
	}
	ms := srv.Marks(w.anna.account, acme, o3.ID)
	if len(ms) != 2 || ms[0].Ended || !ms[1].Ended || ms[0].Message != "Call Bob" || ms[0].Action != "lock" {
		t.Fatalf("the server's marks: %+v", ms)
	}
	// Anna's own mark isn't offered after a list that keeps her key
	srv.Draft(w.anna.account, acme, "lost", map[string]any{"computer": o7.ID, "action": "wipe", "message": ""})
	srv.Advance(time.Minute)
	w.anna.must("1\n"+o7.ID[:8]+"\nyes\n", "sign", "Acme")
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	if out := w.anna.must("2\nyes\nno\n", "admins", "remove", "Acme"); strings.Contains(out, "OFFICE-07 was marked") {
		t.Fatalf("Anna's own mark offered: %s", out)
	}
}

// What a hacked server can show of the marks: a forged one is left out; one it withholds that was seen (or signed)
// here is said, counts for the next mark's time, and keeps an ended mark before it from being offered to sign again
// (it would override the hidden one).
func TestMarksTheServerHides(t *testing.T) {
	w, o3, o7 := withEnrolled(t)
	srv, acme := w.srv, w.company
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv.Draft(w.bob.account, acme, "lost", map[string]any{"computer": o3.ID, "action": "wipe", "message": ""})
	w.bob.must("1\n"+o3.ID[:8]+"\nyes\n", "sign", "Acme")
	srv.Advance(time.Minute)
	srv.Draft(w.anna.account, acme, "found", map[string]any{"computer": o3.ID})
	w.anna.must("1\n"+o3.ID[:8]+"\nyes\n", "sign", "Acme")
	found := srv.Marks(w.anna.account, acme, o3.ID)[0].Signed

	// A mark of another company's key, and the found hidden
	stranger, _ := softkey.New(verify.ES256)
	forgedRaw, _ := verify.Marshal(verify.Mark{Format: 1, Type: "lost", SignedAt: srv.Now().Add(time.Hour).UTC().Truncate(time.Second),
		Company: hexOf(srv.Lists(acme)[0].Hash()), Computer: o7.ID, Admins: 1, Action: "wipe"})
	forged, _ := stranger.SignStatement(forgedRaw, softkey.Options{})
	w.anna.rewriteMarks = func(ms []verify.Signed) []verify.Signed {
		out := []verify.Signed{forged}
		for _, m := range ms {
			if m.Hash() != found.Hash() {
				out = append(out, m)
			}
		}
		return out
	}
	srv.Advance(time.Minute)
	out := w.anna.must("2\nyes\nno\n", "admins", "remove", "Acme")
	if !strings.Contains(out, "OFFICE-03: its newest mark seen here (found, signed ") || !strings.Contains(out, "the server gives: it withholds it") ||
		strings.Contains(out, "OFFICE-03 was marked lost") {
		t.Fatalf("an ended wipe offered over a hidden found:\n%s", out)
	}
	srv.Draft(w.anna.account, acme, "lost", map[string]any{"computer": o7.ID, "action": "lock", "message": ""})
	out = w.anna.must("1\n"+o7.ID[:8]+"\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "It has no mark yet.") {
		t.Fatalf("a forged mark shown:\n%s", out)
	}
	srv.ClearDrafts(acme)
	srv.Draft(w.anna.account, acme, "lost", map[string]any{"computer": o3.ID, "action": "lock", "message": ""})
	srv.Advance(time.Minute)
	out = w.anna.must("1\n"+o3.ID[:8]+"\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "Marked found, signed ") || !strings.Contains(out, "(seen here before; the server no longer gives it: it withholds it)") ||
		!strings.Contains(out, "(ended: a later admin list dropped that key)") {
		t.Fatalf("the hidden found not said:\n%s", out)
	}
}

func hexOf(h [32]byte) string { return hex.EncodeToString(h[:]) }

// forgedFound is a found of the computer signed with a person's key under admin list 2, dated at: what the holder of
// that key can sign after a later list dropped it.
func forgedFound(t *testing.T, w *world, by *person, computer string, at time.Time) verify.Signed {
	t.Helper()
	raw, err := verify.Marshal(verify.Mark{Format: verify.Format, Type: verify.TypeFound, SignedAt: at.UTC().Truncate(time.Second),
		Company: hexOf(w.srv.Lists(w.company)[0].Hash()), Computer: computer, Admins: 2})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := by.dev.Key(verify.KeyID(mustCOSE(t, by))).SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// A found signed with a key a later admin list dropped, after that list (whoever holds the key dates it as they like,
// before the list), and so first seen here after it, ends no lost: the lost it would hide is still offered to sign
// again when its own signer's key is dropped, and stays the computer's newest kept here.
func TestEndedFoundUnseenEndsNoLost(t *testing.T) {
	w, o3, _ := withEnrolled(t)
	srv, acme := w.srv, w.company
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv.Draft(w.bob.account, acme, "lost", map[string]any{"computer": o3.ID, "action": "lock", "message": "Call Bob"})
	w.bob.must("1\n"+o3.ID[:8]+"\nyes\n", "sign", "Acme")
	lost := srv.Marks(w.anna.account, acme, o3.ID)[0]
	forged := forgedFound(t, w, w.bob, o3.ID, lost.SignedAt.Add(time.Second))
	// Signed once admin list 3 dropped Bob's key: the server can give it only from then (the marks read before list 3
	// is signed don't have it)
	w.anna.rewriteMarks = func(ms []verify.Signed) []verify.Signed {
		if len(srv.Lists(acme)) < 3 {
			return ms
		}
		return append(ms, forged)
	}
	srv.Advance(time.Minute)
	out := w.anna.must("2\nyes\nno\nyes\n", "admins", "remove", "Acme")
	if !strings.Contains(out, "OFFICE-03 was marked lost, to be locked, signed ") || !strings.Contains(out, "The mark of OFFICE-03 (Acme) is signed") ||
		!strings.Contains(out, "OFFICE-03 has a found after it, signed ") {
		t.Fatalf("the lost not offered under a found first seen after its key was dropped:\n%s", out)
	}
	co, _, err := w.anna.home.Company(hexOf(srv.Lists(acme)[0].Hash()))
	if err != nil || co == nil {
		t.Fatalf("the company held: %v", err)
	}
	if m, err := verify.ParseMark(co.Marks[o3.ID].Statement); err != nil || m.Type != verify.TypeLost {
		t.Fatalf("kept as the newest: %+v %v", m, err)
	}
	srv.Draft(w.anna.account, acme, "found", map[string]any{"computer": o3.ID})
	srv.Advance(time.Minute)
	if out := w.anna.must("1\n"+o3.ID[:8]+"\nyes\n", "sign", "Acme"); !strings.Contains(out, "(first seen here after a later admin list dropped that key") {
		t.Fatalf("the found first seen after its key was dropped not said:\n%s", out)
	}
}

// The marks standing before an admin list are kept as seen by the administrator who signs it, even ones their home
// never saw: a found its signer signed before the list dropped their key isn't taken for one first seen after it, and
// the wipe before it isn't offered to sign again (a yes would wipe a computer found). One the server hid then and shows
// later is said when the lost is offered.
func TestFoundSeenBeforeItsKeyIsDropped(t *testing.T) {
	w, o3, o7 := withEnrolled(t)
	srv, acme := w.srv, w.company
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	for _, pc := range []verify.Computer{o3, o7} {
		srv.Draft(w.bob.account, acme, "lost", map[string]any{"computer": pc.ID, "action": "wipe", "message": ""})
		w.bob.must("1\n"+pc.ID[:8]+"\nyes\n", "sign", "Acme")
		srv.Advance(time.Minute)
		srv.Draft(w.bob.account, acme, "found", map[string]any{"computer": pc.ID})
		w.bob.must("1\n"+pc.ID[:8]+"\nyes\n", "sign", "Acme")
		srv.Advance(time.Minute)
	}
	found7 := srv.Marks(w.anna.account, acme, o7.ID)[0].Signed
	w.anna.rewriteMarks = func(ms []verify.Signed) []verify.Signed {
		return slices.DeleteFunc(ms, func(m verify.Signed) bool { return m.Hash() == found7.Hash() })
	}
	out := w.anna.must("2\nyes\nno\nno\n", "admins", "remove", "Acme")
	if strings.Contains(out, "OFFICE-03 was marked lost") || !strings.Contains(out, "OFFICE-07 was marked lost, to be wiped") {
		t.Fatalf("a wipe offered over a found seen before its key was dropped:\n%s", out)
	}
	co, _, err := w.anna.home.Company(hexOf(srv.Lists(acme)[0].Hash()))
	if err != nil || co == nil {
		t.Fatalf("the company held: %v", err)
	}
	if m, err := verify.ParseMark(co.Marks[o3.ID].Statement); err != nil || m.Type != verify.TypeFound {
		t.Fatalf("kept as the newest: %+v %v", m, err)
	}

	// The hidden found shown: not counted (first seen after its key was dropped), and said before the wipe is offered
	w.anna.rewriteMarks = nil
	out = w.anna.must("no\nno\n", "restate", "Acme")
	unproven := strings.Index(out, "OFFICE-07 has a found after it, signed ")
	if unproven < 0 || !strings.Contains(out[unproven:], " by Bob, first seen here after a later admin list dropped that key") ||
		unproven > strings.Index(out, "Sign the same mark of OFFICE-07 again") || strings.Contains(out, "OFFICE-03 was marked lost") ||
		!strings.Contains(out, "The mark of OFFICE-07 isn't signed again") {
		t.Fatalf("the found not said before the wipe is offered:\n%s", out)
	}
	if ms := srv.Marks(w.anna.account, acme, ""); len(ms) != 4 {
		t.Fatalf("a mark signed: %+v", ms)
	}
}

// No mark is signed with a state of a key removed since (its names are as it liked), nor offered to sign again.
func TestMarksNotWithAForeignState(t *testing.T) {
	w, o3, o7 := withEnrolled(t)
	srv, acme := w.srv, w.company
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	w.bob.must("", "")
	srv.Draft(w.bob.account, acme, "lost", map[string]any{"computer": o3.ID, "action": "lock", "message": ""})
	w.bob.must("1\n"+o3.ID[:8]+"\nyes\n", "sign", "Acme")
	swapped := []verify.Computer{{ID: o3.ID, Name: "OFFICE-07", Groups: o3.Groups}, {ID: o7.ID, Name: "OFFICE-03", Groups: o7.Groups}}
	srv.Draft(w.bob.account, acme, "state", draft(swapped, map[string]string{}, "wifi"))
	w.bob.must("1\nyes\n", "sign", "Acme")
	w.anna.must("", "")
	srv.Advance(time.Minute)
	out := w.anna.must("2\nyes\n", "admins", "remove", "Acme")
	if !strings.Contains(out, "The lost marks that ended aren't offered to sign again") || strings.Contains(out, "was marked lost") {
		t.Fatalf("a mark offered with a removed key's state:\n%s", out)
	}
	srv.Draft(w.anna.account, acme, "found", map[string]any{"computer": o3.ID})
	if _, err := w.anna.run("1\n"+o3.ID[:8]+"\nyes\n", "sign", "Acme"); err == nil || !strings.Contains(err.Error(), "no mark is signed with it") {
		t.Fatalf("a mark with a removed key's state: %v", err)
	}
}

// A mark is classified by the longest start of the chain it checks under: standing, ended (a later list dropped its
// key), or left out (another company's key; signed by a removed key after its removal, which never stood).
func TestClassifyMark(t *testing.T) {
	anna, _ := softkey.New(verify.ES256)
	bob, _ := softkey.New(verify.ES256)
	t0 := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	sign := func(k *softkey.Key, v any) verify.Signed {
		raw, err := verify.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		s, err := k.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	first := sign(anna, verify.Admins{Format: 1, Type: "admins", SignedAt: t0, Nonce: strings.Repeat("ab", 16), Sequence: 1,
		Administrators: []verify.Administrator{{Name: "Anna", Keys: []verify.Key{anna.ListKey()}}, {Name: "Bob", Keys: []verify.Key{bob.ListKey()}}}})
	company := hexOf(first.Hash())
	second := sign(anna, verify.Admins{Format: 1, Type: "admins", SignedAt: t0.Add(time.Hour), Company: company, Sequence: 2,
		Previous: company, Administrators: []verify.Administrator{{Name: "Anna", Keys: []verify.Key{anna.ListKey()}}}})
	ch, err := verify.VerifyChain(verify.Fingerprint(first.Hash()), []verify.Signed{first, second})
	if err != nil {
		t.Fatal(err)
	}
	mark := func(k *softkey.Key, at time.Time, admins int64) verify.Signed {
		return sign(k, verify.Mark{Format: 1, Type: "lost", SignedAt: at, Company: company, Computer: strings.Repeat("cd", 32),
			Admins: admins, Action: "lock"})
	}
	stranger, _ := softkey.New(verify.ES256)
	for name, c := range map[string]struct {
		s         verify.Signed
		ok, ended bool
		signer    string
	}{
		"Anna's under list 2":             {mark(anna, t0.Add(2*time.Hour), 2), true, false, "Anna"},
		"Anna's under list 1":             {mark(anna, t0.Add(30*time.Minute), 1), true, false, "Anna"},
		"Bob's before his removal":        {mark(bob, t0.Add(30*time.Minute), 1), true, true, "Bob"},
		"Bob's within 5 minutes after it": {mark(bob, t0.Add(time.Hour+4*time.Minute), 1), true, true, "Bob"},
		"Bob's after his removal":         {mark(bob, t0.Add(2*time.Hour), 1), false, false, ""},
		"a stranger's":                    {mark(stranger, t0, 1), false, false, ""},
	} {
		hm, ok := classifyMark(ch, c.s)
		if ok != c.ok || hm.ended != c.ended || hm.signer != c.signer {
			t.Errorf("%s: %v ended %v by %q", name, ok, hm.ended, hm.signer)
		}
	}
}
