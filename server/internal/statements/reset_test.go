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

// A run of the library's reset marks its computer as being reset when it starts (its keys deleted); a reset that
// didn't happen takes the mark off: its script refused or ended with an error, or the computer asking again an hour
// after the start (its run failed then). Another job's run marks nothing.
func TestReset(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	pc := strings.Repeat("a", 64)
	exec(`INSERT INTO computers (id, company_id, public_key, name, state_level) VALUES ($1, $2, '\x00', 'PC', $3)`, pc, e.company, verify.JobValuesLevel)
	keys := func() {
		t.Helper()
		exec(`INSERT INTO bitlocker_keys (computer_id, company_id, protector, drive, given_at)
		      VALUES ($1, $2, '{C5485FC1-A283-4017-9880-A6CADEBFABC0}', 'C:', now()) ON CONFLICT DO NOTHING`, pc, e.company)
		exec(`INSERT INTO bitlocker_passwords (computer_id, protector, password)
		      VALUES ($1, '{C5485FC1-A283-4017-9880-A6CADEBFABC0}', $2) ON CONFLICT DO NOTHING`, pc, strings.Repeat("000000-", 7)+"000000")
	}
	type mark struct {
		at, failed *time.Time
		job        *string
		keys       int
	}
	read := func() mark {
		t.Helper()
		var m mark
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT reset_at, reset_failed_at, reset_job, (SELECT count(*) FROM bitlocker_keys WHERE computer_id = c.id)
			                         FROM computers c WHERE id = $1`, pc).Scan(&m.at, &m.failed, &m.job, &m.keys)
		}); err != nil {
			t.Fatal(err)
		}
		return m
	}
	audited := func(action string) int {
		t.Helper()
		var n int
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE company_id = $1 AND convert_from(entry, 'UTF8') LIKE '%' || $2 || '%'`,
				e.company, `"`+action+`"`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	it, ok := library.Find(ResetItem)
	if !ok || it.Kind != "once" {
		t.Fatal("no reset item in the library")
	}
	reset, _ := PutFile(ctx, e.s, e.admin, e.company, it.Text)
	other, _ := PutFile(ctx, e.s, e.admin, e.company, []byte("Write-Output 1\n"))
	n := 0
	job := func(script [32]byte, item string) string {
		t.Helper()
		n++
		now := time.Now().UTC().Truncate(time.Second)
		id := fmt.Sprintf("%032x", n)
		raw, err := verify.Marshal(verify.Job{Format: 1, Type: "job", SignedAt: now, Company: e.chain.CompanyID(), ID: id,
			Computers: []string{pc}, Script: hex.EncodeToString(script[:]), RunAs: "system", Secrets: []string{},
			StartAfter: now, Expires: now.Add(24 * time.Hour), Limit: 600, Item: item})
		if err != nil {
			t.Fatal(err)
		}
		s, err := e.key.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := SubmitJob(ctx, e.s, e.admin, e.company, s, ""); err != nil {
			t.Fatal(err)
		}
		return id
	}
	code := func(c int) *int { return &c }
	now := time.Now().UTC().Truncate(time.Second)

	// Another job's run: nothing marked
	keys()
	plain := job(other, "")
	if err := StartRun(ctx, e.s, e.company, pc, plain, now); err != nil {
		t.Fatal(err)
	}
	if m := read(); m.at != nil || m.keys != 1 {
		t.Fatalf("a plain job's run: %+v", m)
	}

	// A reset that ended with an error: marked at its start (keys deleted), the mark off at its end
	first := job(reset, ResetItem)
	if err := StartRun(ctx, e.s, e.company, pc, first, now); err != nil {
		t.Fatal(err)
	}
	if m := read(); m.at == nil || !m.at.Equal(now) || m.job == nil || *m.job != first || m.keys != 0 || m.failed != nil {
		t.Fatalf("a reset's start: %+v", m)
	}
	if audited("computer.reset_started") != 1 {
		t.Fatal("the reset's start not in the audit log")
	}
	// Keys deleted, the mark stands: CheckReset before the hour does nothing
	if failed, err := CheckReset(ctx, e.s, e.company, pc, &now, now.Add(30*time.Minute)); err != nil || failed {
		t.Fatalf("before the hour: %v %v", failed, err)
	}
	if err := EndRun(ctx, e.s, e.company, pc, first, RunEnd{Status: RunDone, ExitCode: code(1)}, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if m := read(); m.at != nil || m.job != nil || m.failed == nil || !m.failed.Equal(now.Add(time.Minute)) {
		t.Fatalf("a reset that ended with an error: %+v", m)
	}
	if audited("computer.reset_failed") != 1 {
		t.Fatal("the failed reset not in the audit log")
	}

	// A reset refused (its values or life): the mark off
	refused := job(reset, ResetItem)
	if err := StartRun(ctx, e.s, e.company, pc, refused, now); err != nil {
		t.Fatal(err)
	}
	if m := read(); m.at == nil || m.failed != nil {
		t.Fatalf("a second reset's start: %+v", m)
	}
	if err := EndRun(ctx, e.s, e.company, pc, refused, RunEnd{Status: RunRefused, Reason: "x"}, now); err != nil {
		t.Fatal(err)
	}
	if m := read(); m.at != nil {
		t.Fatalf("a refused reset: %+v", m)
	}

	// A reset done (exit code 0) whose computer asks again an hour after its end: not reset, its run failed
	keys()
	done := job(reset, ResetItem)
	if err := StartRun(ctx, e.s, e.company, pc, done, now); err != nil {
		t.Fatal(err)
	}
	if err := EndRun(ctx, e.s, e.company, pc, done, RunEnd{Status: RunDone, ExitCode: code(0)}, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if m := read(); m.at == nil || m.keys != 0 {
		t.Fatalf("a reset done: %+v", m)
	}
	// An hour after the start, not yet after the end: nothing
	if failed, err := CheckReset(ctx, e.s, e.company, pc, &now, now.Add(ResetFor)); err != nil || failed {
		t.Fatalf("an hour after the start: %v %v", failed, err)
	}
	if failed, err := CheckReset(ctx, e.s, e.company, pc, &now, now.Add(time.Minute+ResetFor)); err != nil || !failed {
		t.Fatalf("an hour after: %v %v", failed, err)
	}
	if m := read(); m.at != nil || m.failed == nil {
		t.Fatalf("an hour after: %+v", m)
	}
	var status, reason string
	var exit *int
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status, reason, exit_code FROM job_runs WHERE job = $1`, done).Scan(&status, &reason, &exit)
	}); err != nil {
		t.Fatal(err)
	}
	if status != RunFailed || reason != NotReset || exit == nil || *exit != 0 {
		t.Fatalf("the run of a reset that didn't happen: %s %q %v", status, reason, exit)
	}
	runOf := func(job string) (string, string) {
		t.Helper()
		var status, reason string
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT status, reason FROM job_runs WHERE job = $1`, job).Scan(&status, &reason)
		}); err != nil {
			t.Fatal(err)
		}
		return status, reason
	}
	// Once only: the mark gone, a check again does nothing
	if failed, err := CheckReset(ctx, e.s, e.company, pc, &now, now.Add(2*ResetFor)); err != nil || failed {
		t.Fatalf("again: %v %v", failed, err)
	}

	// A reset's run that ended failed (no exit code) keeps the mark: Windows may have restarted into the reset; an
	// hour after that end, the mark goes, the run kept as it ended
	gone := job(reset, ResetItem)
	if err := StartRun(ctx, e.s, e.company, pc, gone, now); err != nil {
		t.Fatal(err)
	}
	if err := EndRun(ctx, e.s, e.company, pc, gone, RunEnd{Status: RunFailed, Reason: "the agent stopped while it ran"}, now); err != nil {
		t.Fatal(err)
	}
	if m := read(); m.at == nil {
		t.Fatalf("a reset's run that failed: %+v", m)
	}
	// An end told twice isn't a run any more
	if err := EndRun(ctx, e.s, e.company, pc, gone, RunEnd{Status: RunDone, ExitCode: code(1)}, now); !errors.Is(err, ErrNoRun) {
		t.Fatalf("an end told twice: %v", err)
	}
	if m := read(); m.at == nil {
		t.Fatalf("after an end told twice: %+v", m)
	}
	if failed, err := CheckReset(ctx, e.s, e.company, pc, &now, now.Add(ResetFor)); err != nil || !failed {
		t.Fatalf("an hour after a failed run: %v %v", failed, err)
	}
	if st, why := runOf(gone); st != RunFailed || why != "the agent stopped while it ran" {
		t.Fatalf("a failed run kept: %s %q", st, why)
	}

	// Still running an hour after its start (the agent tells it as the script starts): not reset, failed then
	slow := job(reset, ResetItem)
	if err := StartRun(ctx, e.s, e.company, pc, slow, now); err != nil {
		t.Fatal(err)
	}
	if failed, err := CheckReset(ctx, e.s, e.company, pc, &now, now.Add(ResetFor)); err != nil || !failed {
		t.Fatalf("running an hour: %v %v", failed, err)
	}
	if st, why := runOf(slow); st != RunFailed || why != NotReset {
		t.Fatalf("a run still running: %s %q", st, why)
	}

	// A second reset while one is marked takes its place: the first, done, didn't reset the computer
	first2 := job(reset, ResetItem)
	if err := StartRun(ctx, e.s, e.company, pc, first2, now); err != nil {
		t.Fatal(err)
	}
	if err := EndRun(ctx, e.s, e.company, pc, first2, RunEnd{Status: RunDone, ExitCode: code(0)}, now); err != nil {
		t.Fatal(err)
	}
	second := job(reset, ResetItem)
	if err := StartRun(ctx, e.s, e.company, pc, second, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if m := read(); m.job == nil || *m.job != second {
		t.Fatalf("the second reset's mark: %+v", m)
	}
	if st, why := runOf(first2); st != RunFailed || why != NotResetAgain {
		t.Fatalf("the first of two: %s %q", st, why)
	}
	// ... and one still running too; its end told late isn't a run any more
	third := job(reset, ResetItem)
	if err := StartRun(ctx, e.s, e.company, pc, third, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if st, why := runOf(second); st != RunFailed || why != NotResetAgain {
		t.Fatalf("a running first of two: %s %q", st, why)
	}
	if err := EndRun(ctx, e.s, e.company, pc, second, RunEnd{Status: RunDone, ExitCode: code(0)}, now); !errors.Is(err, ErrNoRun) {
		t.Fatalf("a taken-over run's end: %v", err)
	}
	// Still running an hour on: failed, counted once for billing as it ends
	failedRuns := func() int64 {
		t.Helper()
		var n int64
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT coalesce(sum(n), 0) FROM billing_counts WHERE company_id = $1 AND kind = 'job_runs_failed'`,
				e.company).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := failedRuns()
	at := now.Add(2 * time.Minute)
	if failed, err := CheckReset(ctx, e.s, e.company, pc, &at, at.Add(ResetFor)); err != nil || !failed {
		t.Fatalf("a third running an hour: %v %v", failed, err)
	}
	if n := failedRuns(); n != before+1 {
		t.Fatalf("billing's failed runs: %d, want %d", n, before+1)
	}

	// Refused before its start (the agent couldn't tell it, or its time passed): nothing marked
	waiting := job(reset, ResetItem)
	if err := EndRun(ctx, e.s, e.company, pc, waiting, RunEnd{Status: RunRefused, Reason: "x"}, now); err != nil {
		t.Fatal(err)
	}
	if m := read(); m.at != nil || m.job != nil {
		t.Fatalf("a reset refused before its start: %+v", m)
	}
}
