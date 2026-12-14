package app

import (
	"strings"
	"testing"

	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
)

// Drafts made together by one action of the panel (v1.3, 31b) are one choice, signed one after the other, each shown
// as alone, the security key's PIN asked once; one cancelled leaves it and those after it waiting.
func TestDraftsTogether(t *testing.T) {
	w, o3, o7 := withState(t)
	srv, acme := w.srv, w.company
	script := srv.File(w.anna.account, acme, []byte("Write-Output 'hello'\n"))
	srv.Draft(w.anna.account, acme, "job", jobDraftOf(script, []string{o3.ID}, []string{}))
	o3.Groups = []string{"office", "sales"}
	// The first job by the group the state before it makes: only a base reloaded after the state has it
	srv.DraftsTogether(w.anna.account, acme,
		servertest.Typed{Type: "state", Body: draft([]verify.Computer{o3, o7}, map[string]string{}, "wifi")},
		servertest.Typed{Type: "job", Body: jobDraftOf(script, []string{}, []string{"sales"})},
		servertest.Typed{Type: "job", Body: jobDraftOf(script, []string{o7.ID}, []string{})})

	// The list: the lone draft, then the three made together as one
	w.anna.dev.PIN = "1234"
	w.anna.secrets = []string{"1234"} // asked once: a second ask finds none and fails
	out := w.anna.must("2\nyes\nyes\nyes\n", "sign", "Acme")
	for _, want := range []string{"1) job, by ", "2) 3 drafts made together: state, job, job, by ", "Draft 1 of 3 (state, by anna@example.com):",
		"~ OFFICE-03", "sales", "State 2", "Draft 2 of 3 (job, by anna@example.com):", "Computers (1): OFFICE-03",
		"from the groups sales", "Draft 3 of 3 (job, by anna@example.com):", "Computers (1): OFFICE-07"} {
		if !strings.Contains(out, want) {
			t.Errorf("signed together, no %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "is signed and with the server"); n != 3 || strings.Count(out, "Security key: ") != 1 {
		t.Errorf("%d signed (want 3), the key opened %d times (want once):\n%s", n, strings.Count(out, "Security key: "), out)
	}
	if n := srv.Drafts(w.anna.account, acme); n != 1 || w.anna.dev.Closes == 0 {
		t.Fatalf("%d drafts wait, want the lone one; the key closed %d times", n, w.anna.dev.Closes)
	}

	// One cancelled, then not gone on: it and those after it wait, those before it signed
	srv.ClearDrafts(acme)
	srv.DraftsTogether(w.anna.account, acme,
		servertest.Typed{Type: "job", Body: jobDraftOf(script, []string{o3.ID}, []string{})},
		servertest.Typed{Type: "job", Body: jobDraftOf(script, []string{o7.ID}, []string{})},
		servertest.Typed{Type: "job", Body: jobDraftOf(script, []string{o7.ID}, []string{})})
	w.anna.secrets = []string{"1234"}
	out = w.anna.must("1\nyes\nno\nno\n", "sign", "Acme")
	if !strings.Contains(out, "Nothing was signed.") || !strings.Contains(out, "Go on with the next draft made together (1 left)?") ||
		!strings.Contains(out, "2 of the 3 drafts made together still wait") {
		t.Fatalf("one cancelled:\n%s", out)
	}
	if n := srv.Drafts(w.anna.account, acme); n != 2 {
		t.Fatalf("%d drafts wait after one cancelled, want 2", n)
	}
	// ... signed later, still together
	w.anna.secrets = []string{"1234"}
	out = w.anna.must("1\nyes\nyes\n", "sign", "Acme")
	if !strings.Contains(out, "1) 2 drafts made together: job, job") || srv.Drafts(w.anna.account, acme) != 0 {
		t.Fatalf("the rest signed later:\n%s", out)
	}
	// One the server's state refuses (its computer gone from it), gone on past: the one after it signed, it waits
	srv.ClearDrafts(acme)
	srv.DraftsTogether(w.anna.account, acme,
		servertest.Typed{Type: "job", Body: jobDraftOf(script, []string{computerID("GONE-01")}, []string{})},
		servertest.Typed{Type: "job", Body: jobDraftOf(script, []string{o7.ID}, []string{})})
	w.anna.secrets = []string{"1234"}
	out, err := w.anna.run("1\nyes\nyes\n", "sign", "Acme")
	if err == nil || !strings.Contains(out, "Draft 2 of 2") || !strings.Contains(out, "is signed and with the server") ||
		!strings.Contains(out, "1 of the 2 drafts made together still wait") || srv.Drafts(w.anna.account, acme) != 1 {
		t.Fatalf("one refused, gone on past: %v\n%s", err, out)
	}
}
