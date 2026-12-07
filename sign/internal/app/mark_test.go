package app

import (
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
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
	w.anna.must("1\n"+o3.ID[:8]+"\n"+o7.ID[:8]+"\nyes\n", "sign", "Acme")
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
	if !strings.Contains(out, "OFFICE-03 was marked lost, to be locked, signed ") || !strings.Contains(out, "by Bob, whose key the newest admin list no longer has") ||
		!strings.Contains(out, "The message on the recovery screen: Call Bob") || !strings.Contains(out, "The mark of OFFICE-03 (Acme) is signed") ||
		strings.Contains(out, "OFFICE-07 was marked") {
		t.Fatalf("signed again:\n%s", out)
	}
	ms := srv.Marks(w.anna.account, acme, o3.ID)
	if len(ms) != 2 || ms[0].Ended || !ms[1].Ended || ms[0].Message != "Call Bob" || ms[0].Action != "lock" {
		t.Fatalf("the server's marks: %+v", ms)
	}
	// Declined: said, and offered again with restate
	srv.Draft(w.anna.account, acme, "lost", map[string]any{"computer": o7.ID, "action": "wipe", "message": ""})
	srv.Advance(time.Minute)
	w.anna.must("1\n"+o7.ID[:8]+"\nyes\n", "sign", "Acme")
	w.anna.must("Bob\n"+w.bobKey+"\nyes\nno\n", "admins", "add", "Acme")
	if out := w.anna.must("2\nyes\nno\nno\n", "admins", "remove", "Acme"); strings.Contains(out, "OFFICE-07 was marked") {
		t.Fatalf("Anna's own mark offered: %s", out)
	}
}
