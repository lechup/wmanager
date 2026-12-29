package statements

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/store/storetest"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// Starting an action on a computer the newest state lists but the server no longer has (removed since the state was
// signed): refused, alone or with another, with no run made and nothing "started" in the audit log.
func TestStartActionRemoved(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	x, y := strings.Repeat("1", 64), strings.Repeat("2", 64)
	db := storetest.Superuser(t, e.s)
	for id, name := range map[string]string{x: "OFFICE-01", y: "OFFICE-02"} {
		if _, err := db.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, $3, $4)`,
			id, e.company, []byte(name), name); err != nil {
			t.Fatal(err)
		}
	}
	script, err := PutFile(ctx, e.s, e.admin, e.company, []byte("Restart-Computer\n"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := verify.Marshal(verify.State{Format: 1, Type: "state", SignedAt: time.Now().UTC().Truncate(time.Second),
		Company: e.chain.CompanyID(), Admins: 1, Serial: 1, Server: server, Release: strings.Repeat("ab", 32),
		Settings: verify.DefaultSettings(), Computers: []verify.Computer{{ID: x, Name: "OFFICE-01", Groups: []string{"office"}},
			{ID: y, Name: "OFFICE-02", Groups: []string{"office"}}},
		Files:   map[string]string{"actions/restart.ps1": hex.EncodeToString(script[:])},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{}}, Secrets: map[string]string{},
		Actions: []verify.Action{{Name: "restart", Script: "actions/restart.ps1", Groups: []string{"office"}, RunAs: "system",
			Params: []verify.ActionParam{}, PerHour: 10, Limit: 120}}})
	st, err := e.key.SignStatement(raw, softkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SubmitState(ctx, e.s, server, e.admin, e.company, st, "", nil); err != nil {
		t.Fatal(err)
	}
	if err := computers.Remove(ctx, e.s, e.admin, e.company, x); err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]string{{x}, {x, y}} {
		if _, err := StartAction(ctx, e.s, e.admin, e.company, "restart", list, map[string]string{}, time.Now()); !errors.Is(err, ErrRemovedComputer) ||
			!errors.Is(err, ErrNotForThem) {
			t.Errorf("started on %d computers, one removed: %v", len(list), err)
		}
	}
	var runs, started int
	if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM action_runs WHERE company_id = $1),
	                                   (SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%"action.started"%')`,
		e.company).Scan(&runs, &started); err != nil {
		t.Fatal(err)
	}
	if runs != 0 || started != 0 {
		t.Fatalf("%d runs, %d action.started entries: want none", runs, started)
	}
	// The one still there: started
	if _, err := StartAction(ctx, e.s, e.admin, e.company, "restart", []string{y}, map[string]string{}, time.Now()); err != nil {
		t.Fatalf("the computer still there: %v", err)
	}
}
