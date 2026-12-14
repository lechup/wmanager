package statements

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

// A library job for an employee names them in its runs (v1.3, 31b); EmployeeRuns gives the newest run of an item for
// them on each computer, expired past its time, to the company's administrators only.
func TestEmployeeRuns(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	pc, pc2 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, state_level)
		                        VALUES ($1, $3, '\x00', 'PC', $4), ($2, $3, '\x00', 'PC2', $4)`, pc, pc2, e.company, verify.JobValuesLevel)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	it, _ := library.Find("employee-leave")
	leave, _ := PutFile(ctx, e.s, e.admin, e.company, it.Text)
	emp, other := strings.Repeat("e", 32), strings.Repeat("f", 32)
	n := 0
	job := func(employee string, expires time.Duration, computers ...string) string {
		t.Helper()
		n++
		now := time.Now().UTC().Truncate(time.Second)
		id := fmt.Sprintf("%032x", n)
		raw, err := verify.Marshal(verify.Job{Format: 1, Type: "job", SignedAt: now, Company: e.chain.CompanyID(), ID: id,
			Computers: computers, Script: hex.EncodeToString(leave[:]), RunAs: "system", Secrets: []string{},
			StartAfter: now, Expires: now.Add(expires), Limit: 600, Item: "employee-leave",
			Values: map[string]string{"employee": employee, "account": "jan", "share": "", "leave_date": "2026-12-14"}})
		if err != nil {
			t.Fatal(err)
		}
		s, _ := e.key.SignStatement(raw, softkey.Options{})
		if err := SubmitJob(ctx, e.s, e.admin, e.company, s, ""); err != nil {
			t.Fatal(err)
		}
		return id
	}
	now := time.Now().UTC()
	first := job(emp, 24*time.Hour, pc, pc2)
	if err := StartRun(ctx, e.s, e.company, pc, first, now); err != nil {
		t.Fatal(err)
	}
	if err := EndRun(ctx, e.s, e.company, pc, first, RunEnd{Status: RunDone, ExitCode: new(12)}, now); err != nil {
		t.Fatal(err)
	}
	again := job(emp, time.Hour, pc) // the newest on pc, past its time when read 2 hours on
	job(other, 24*time.Hour, pc)     // another employee's

	runs, err := EmployeeRuns(ctx, e.s, e.admin, e.company, emp, "employee-leave", now.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 || runs[pc].Job != again || runs[pc].Status != "expired" || runs[pc2].Job != first || runs[pc2].Status != "waiting" {
		t.Fatalf("the employee's runs: %+v", runs)
	}
	if runs, _ := EmployeeRuns(ctx, e.s, e.admin, e.company, emp, "employee-remove", now); len(runs) != 0 {
		t.Fatalf("another item's runs: %+v", runs)
	}
	if _, err := EmployeeRuns(ctx, e.s, e.person, e.company, emp, "employee-leave", now); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("a person's: %v", err)
	}
	// A job not of the library names nobody
	plain, _ := PutFile(ctx, e.s, e.admin, e.company, []byte("Write-Output 1\n"))
	n++
	raw, _ := verify.Marshal(verify.Job{Format: 1, Type: "job", SignedAt: now.Truncate(time.Second), Company: e.chain.CompanyID(),
		ID: fmt.Sprintf("%032x", n), Computers: []string{pc2}, Script: hex.EncodeToString(plain[:]), RunAs: "system", Secrets: []string{},
		StartAfter: now.Truncate(time.Second), Expires: now.Add(time.Hour), Limit: 600})
	s, _ := e.key.SignStatement(raw, softkey.Options{})
	if err := SubmitJob(ctx, e.s, e.admin, e.company, s, ""); err != nil {
		t.Fatal(err)
	}
	var named int
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM job_runs WHERE company_id = $1 AND employee <> ''`, e.company).Scan(&named)
	}); err != nil || named != 4 {
		t.Fatalf("runs naming an employee: %d %v", named, err)
	}
}
