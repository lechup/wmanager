package statements

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// A Windows reset (v1.3, requirement 31; docs/v1.3.md "reset"): the library's `reset` item, a signed job of its own.
// When its run starts, the computer is marked as being reset: as for a wipe, its BitLocker keys are deleted, and none
// is asked for or taken while the mark stands (inventory), as the run's end may never come (Windows restarts a few
// seconds after the call). A reset that didn't happen takes the mark off, saying when: its script refused, or ended
// with an error (RunKind.End), or the computer asking the server again ResetFor after the start (CheckReset); its
// keys are then taken again. A computer reset comes back as a new one (installed again), its old one left marked.

// ResetItem is the library's item of a Windows reset.
const ResetItem = "reset"

// ResetFor is how long after a reset's start a computer that asks the server again is taken as not reset: the
// reset itself, from its call to Windows' setup, took about 50 minutes on the test machines (trial 33), and the
// computer asks no more once Windows restarts into it.
const ResetFor = time.Hour

// NotReset is the reason given to a reset's run that didn't reset the computer, by the computer asking again.
const NotReset = "the computer wasn't reset: it asked the server again an hour after the reset's start"

// startReset marks the computer as being reset by the job's run (in the run's start): its keys deleted. The
// computer's row is updated first, as the keys' sends lock it before they write (inventory.TakeBitLockerKeys).
func startReset(ctx context.Context, tx pgx.Tx, companyID, computerID, job string, now time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE computers SET reset_at = $2, reset_job = $3, reset_failed_at = NULL WHERE id = $1`,
		computerID, now, job); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM bitlocker_keys WHERE computer_id = $1`, computerID)
	if err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "computer:"+computerID, "computer.reset_started",
		map[string]any{"computer": computerID, "job": job, "keys_deleted": tag.RowsAffected()})
	return err
}

// endReset takes the computer's mark of the job's reset off (it didn't reset it): when, and why (the run's reason,
// when given). Nothing when the computer's mark is another run's.
func endReset(ctx context.Context, tx pgx.Tx, companyID, computerID, job, why string, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE computers SET reset_at = NULL, reset_job = NULL, reset_failed_at = $3
	                          WHERE id = $1 AND reset_job = $2`, computerID, job, now)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	d := map[string]any{"computer": computerID, "job": job}
	if why != "" {
		d["why"] = why
	}
	_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "computer:"+computerID, "computer.reset_failed", d)
	return err
}

// CheckReset is the computer asking the server (its poll) while marked as being reset (resetAt): ResetFor after the
// start, it wasn't reset. Its run is marked failed, ended now (so the alerts' failed runs have it; one that ended by
// itself keeps its exit code and output), and the mark goes; true then.
func CheckReset(ctx context.Context, s *store.Store, companyID, computerID string, resetAt *time.Time, now time.Time) (bool, error) {
	if resetAt == nil || now.Sub(*resetAt) < ResetFor {
		return false, nil
	}
	done := false
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var job string
		err := tx.QueryRow(ctx, `SELECT reset_job FROM computers WHERE id = $1 AND company_id = $2 AND reset_at <= $3
		                         FOR NO KEY UPDATE`, computerID, companyID, now.Add(-ResetFor)).Scan(&job)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // taken off meanwhile
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE job_runs SET status = 'failed', reason = $4, ended_at = $5
		                           WHERE company_id = $1 AND computer_id = $2 AND job = $3 AND status IN ('running', 'done')`,
			companyID, computerID, job, NotReset, now); err != nil {
			return err
		}
		done = true
		return endReset(ctx, tx, companyID, computerID, job, NotReset, now)
	})
	return done, err
}
