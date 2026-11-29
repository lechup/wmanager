package agent

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
)

// The agent's poll says what it holds (with its statement's hash) and what its copy has; a state the server lost
// (a backup restored) it gives back when asked, and it counts again.
func TestReportHeld(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Managed = filepath.Join(t.TempDir(), "managed")
	me := []verify.Computer{{ID: a.Identity.Computer, Name: "OFFICE-03", Groups: []string{}}}
	srv.SubmitState(acme.admin, acme.id, acme.stateWith(t, 1, me, map[string]string{}))
	row := func() (int64, int64, bool) { return srv.Report(a.Identity.Computer) }
	a.Step(ctx) // takes state 1
	if _, err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	srv.Advance(servertest.ReportEvery)
	a.Step(ctx) // says it holds and runs 1
	if held, applied, proven := row(); held != 1 || applied != 1 || !proven {
		t.Fatalf("the report: held %d, applied %d, proven %v", held, applied, proven)
	}
	// The server loses its states: the computer's report isn't proven, until the agent gives it back when asked
	srv.LoseStates(acme.id)
	srv.Advance(servertest.ReportEvery)
	a.Step(ctx) // asked for it with the answer, and gives it
	if _, _, proven := row(); !proven {
		t.Fatal("the state given back isn't proven")
	}
}
