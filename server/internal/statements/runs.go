package statements

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/billing"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// The runs of the signed jobs (stage 5a, docs/agent.md "Single jobs"): one for each computer a job names, made
// when it is kept (SubmitJob), handed to the computer at its poll while it waits, and told by the computer as it
// goes. What the computer tells is only shown: it runs a job only when the job's signature and times check out.

// MaxOutput is how much of a run's output the server keeps; the rest is cut (and said to be).
const MaxOutput = 1 << 20

// MaxDelivered is how many jobs a poll hands out at once (the rest at the next).
const MaxDelivered = 20

// The ends of a run as a computer tells them.
const (
	RunDone    = "done"    // it ran, exit code 0 or not
	RunFailed  = "failed"  // it ran out of time, or couldn't be run
	RunRefused = "refused" // the computer didn't run it: a check failed (the reason says which)
	RunStopped = "stopped" // a signed stop ended it, or kept it from running
)

// ErrNoRun is a run that isn't this computer's, or isn't in the state the call needs.
var ErrNoRun = errors.New("statements: no such run of a job for this computer")

// Delivery is a job handed to a computer: its place in the order the jobs came, and the job, signed.
type Delivery struct {
	Seq    int64         `json:"seq"`
	Signed verify.Signed `json:"signed"`
}

// addStops makes a stop's deliveries, one for each computer it names the company has, and stops the runs of the job
// still waiting on those (not handed any more; one handed already is the agent's to refuse).
func addStops(ctx context.Context, tx pgx.Tx, companyID string, st *verify.Stop, hash [32]byte) error {
	if _, err := tx.Exec(ctx, `INSERT INTO job_stops (company_id, job, computer_id, stop)
	                           SELECT $1, $2, id, $3 FROM computers WHERE company_id = $1 AND id = ANY($4)
	                           ON CONFLICT DO NOTHING`, companyID, st.Job, hash[:], st.Computers); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE job_runs SET status = 'stopped', ended_at = now(), reason = 'stopped before it started'
	                          WHERE company_id = $1 AND job = $2 AND computer_id = ANY($3) AND status = 'waiting'`,
		companyID, st.Job, st.Computers)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	return billing.CountNow(ctx, tx, companyID, billing.JobRunsStopped, int(tag.RowsAffected())) // v1.3, requirement 36
}

// WaitingStops are the signed stops naming the computer, after the one it was handed last (after: its seq), of jobs
// that may still run (not a day past their expiry by the server's clock): an agent started anew asks after 0.
func WaitingStops(ctx context.Context, s *store.Store, companyID, computerID string, after int64, now time.Time) ([]Delivery, error) {
	out := []Delivery{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT s.seq, st.signed FROM job_stops s
		                            JOIN statements st ON st.company_id = s.company_id AND st.type = 'stop' AND st.hash = s.stop
		                            JOIN job_runs r ON r.company_id = s.company_id AND r.job = s.job AND r.computer_id = s.computer_id
		                            WHERE s.company_id = $1 AND s.computer_id = $2 AND s.seq > $3 AND r.expires > $5
		                            ORDER BY s.seq LIMIT $4`, companyID, computerID, after, MaxDelivered, now.Add(-24*time.Hour))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Delivery
			var raw []byte
			if err := rows.Scan(&d.Seq, &raw); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &d.Signed); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// addRuns makes the runs of a job being kept, one for each of its computers the company has.
func addRuns(ctx context.Context, tx pgx.Tx, companyID string, j *verify.Job) error {
	script, err := hex.DecodeString(j.Script)
	if err != nil {
		return err
	}
	// A library job for an employee (v1.3, 31b) names them by its value "employee", and keeps its values: the
	// employee's page shows its runs, by computer and account
	employee, values := "", map[string]string{}
	if j.Item != "" && j.Values != nil {
		employee, values = j.Values["employee"], j.Values
	}
	_, err = tx.Exec(ctx, `INSERT INTO job_runs (company_id, job, computer_id, expires, script, item, employee, job_values)
	                       SELECT $1, $2, id, $3, $4, $6, $7, $8 FROM computers WHERE company_id = $1 AND id = ANY($5)`,
		companyID, j.ID, j.Expires, script, j.Computers, j.Item, employee, values)
	return err
}

// WaitingJobs are the jobs waiting for the computer, after the one it was handed last (after: its seq), not
// expired by the server's clock (the computer checks with its own); a run whose time is past is marked expired.
func WaitingJobs(ctx context.Context, s *store.Store, companyID, computerID string, after int64, now time.Time) ([]Delivery, error) {
	out := []Delivery{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE job_runs SET status = 'expired' WHERE company_id = $1 AND computer_id = $2
		                             AND status = 'waiting' AND expires <= $3`, companyID, computerID, now); err != nil {
			return err
		}
		// None to a computer marked lost (v1.2, requirement 30): they wait, and expire
		rows, err := tx.Query(ctx, `SELECT r.seq, st.signed FROM job_runs r
		                            JOIN statements st ON st.company_id = r.company_id AND st.type = 'job' AND st.job = r.job
		                            WHERE r.company_id = $1 AND r.computer_id = $2 AND r.status = 'waiting' AND r.seq > $3
		                              AND NOT EXISTS (SELECT 1 FROM computers c WHERE c.id = $2 AND c.lost IS NOT NULL)
		                            ORDER BY r.seq LIMIT $4`, companyID, computerID, after, MaxDelivered)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Delivery
			var raw []byte
			if err := rows.Scan(&d.Seq, &raw); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &d.Signed); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// RunKind is the kind of run a computer tells of: a signed job's, or an action's approved in advance.
type RunKind struct{ table, key, lost, name, item string }

// The kinds of runs: their table, the column of their id, and which of them a computer marked lost may start ($2 is
// the computer: v1.2, requirement 30).
var (
	JobRuns    = RunKind{"job_runs", "job", "false", "''", "item"}
	ActionRuns = RunKind{"action_runs", "id", "action = '" + LostAction + "'", "action", "''"}
)

// LostAction is the only action approved in advance a computer marked lost runs: isolation (decided 2026-12-05).
const LostAction = "isolate"

// ReleaseAction is the action that lifts an isolation: like isolation, only people start it, never an API token.
const ReleaseAction = "release"

// q is a query on the kind's table and id (written {runs}, {key}, {may_lost}, {name} and {item}: never anything a
// request gives).
func (k RunKind) q(sql string) string {
	return strings.NewReplacer("{runs}", k.table, "{key}", k.key, "{may_lost}", k.lost, "{name}", k.name, "{item}", k.item).Replace(sql)
}

// StartRun is the computer telling it starts the job's run.
func StartRun(ctx context.Context, s *store.Store, companyID, computerID, job string, now time.Time) error {
	return JobRuns.Start(ctx, s, companyID, computerID, job, now)
}

// Start is the computer telling it starts the run; a run of the library's reset marks the computer as being reset
// (startReset).
func (k RunKind) Start(ctx context.Context, s *store.Store, companyID, computerID, id string, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var item string
		err := tx.QueryRow(ctx, k.q(`UPDATE {runs} SET status = 'running', started_at = $4
		                             WHERE company_id = $1 AND computer_id = $2 AND {key} = $3 AND status = 'waiting'
		                               AND ({may_lost} OR NOT EXISTS (SELECT 1 FROM computers c WHERE c.id = $2 AND c.lost IS NOT NULL))
		                             RETURNING {item}`), companyID, computerID, id, now).Scan(&item)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoRun
		} else if err != nil {
			return err
		}
		if k == JobRuns && item == ResetItem {
			return startReset(ctx, tx, companyID, computerID, id, now)
		}
		return nil
	})
}

// ErrOutputFull is a run whose output the server keeps no more of (MaxOutput): the computer stops giving it.
var ErrOutputFull = errors.New("statements: the server keeps no more of this run's output")

// RunOutput adds to the run's output what the computer says the script wrote (secrets masked on the computer), up to
// MaxOutput: ErrOutputFull once it is cut (the part that fits kept).
func RunOutput(ctx context.Context, s *store.Store, companyID, computerID, job, text string) error {
	return JobRuns.Output(ctx, s, companyID, computerID, job, text)
}

// Output adds to the run's output (RunOutput).
func (k RunKind) Output(ctx context.Context, s *store.Store, companyID, computerID, job, text string) error {
	text = strings.ToValidUTF8(strings.ReplaceAll(text, "\x00", ""), "?")
	full := false // told after the transaction: the part that fits, and the mark, are kept
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var cut bool
		err := tx.QueryRow(ctx, k.q(`UPDATE {runs} SET output = output || left($4, greatest(0, $5 - length(output))),
		                           output_cut = length(output) + length($4) > $5
		                         WHERE company_id = $1 AND computer_id = $2 AND {key} = $3 AND status = 'running' AND NOT output_cut
		                         RETURNING output_cut`), companyID, computerID, job, text, MaxOutput).Scan(&cut)
		if errors.Is(err, pgx.ErrNoRows) {
			err := tx.QueryRow(ctx, k.q(`SELECT output_cut FROM {runs} WHERE company_id = $1 AND computer_id = $2 AND {key} = $3
			                           AND status = 'running'`), companyID, computerID, job).Scan(&cut)
			if err == nil && cut {
				full = true
				return nil
			}
			return ErrNoRun
		}
		full = cut
		return err
	})
	if err == nil && full {
		return ErrOutputFull
	}
	return err
}

// RunEnd is how a run ended, as the computer tells it.
type RunEnd struct {
	Status   string `json:"status"`              // RunDone, RunFailed, RunRefused or RunStopped
	ExitCode *int   `json:"exit_code,omitempty"` // when it ran to its end
	TookMs   int64  `json:"took_ms"`
	Reason   string `json:"reason,omitempty"` // why it was refused, or failed
}

// EndRun is the computer telling how the run ended: refused before it started, or done or failed once it did (or
// before the server heard it start).
func EndRun(ctx context.Context, s *store.Store, companyID, computerID, job string, e RunEnd, now time.Time) error {
	return JobRuns.End(ctx, s, companyID, computerID, job, e, now)
}

// End is the computer telling how the run ended (EndRun); an action's run isn't stopped (it has no stop).
func (k RunKind) End(ctx context.Context, s *store.Store, companyID, computerID, job string, e RunEnd, now time.Time) error {
	switch {
	case e.Status == RunDone, e.Status == RunFailed, e.Status == RunRefused, e.Status == RunStopped && k == JobRuns:
	default:
		return fmt.Errorf("%w: a run ends done, failed, refused or stopped", ErrNoRun)
	}
	if e.TookMs < 0 {
		e.TookMs = 0
	}
	reason := e.Reason
	if len(reason) > 2000 {
		reason = reason[:2000]
	}
	reason = strings.ToValidUTF8(strings.ReplaceAll(reason, "\x00", ""), "?")
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var name, item string
		err := tx.QueryRow(ctx, k.q(`UPDATE {runs} SET status = $4, exit_code = $5, took_ms = $6, reason = $7, ended_at = $8
		                             WHERE company_id = $1 AND computer_id = $2 AND {key} = $3 AND status IN ('waiting', 'running')
		                             RETURNING {name}, {item}`),
			companyID, computerID, job, e.Status, e.ExitCode, e.TookMs, reason, now).Scan(&name, &item)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoRun
		} else if err != nil {
			return err
		}
		// A reset whose script says it didn't start it (refused, or ended with an error): the mark taken off at once
		if k == JobRuns && item == ResetItem && (e.Status == RunRefused || e.Status == RunDone && e.ExitCode != nil && *e.ExitCode != 0) {
			if err := endReset(ctx, tx, companyID, computerID, job, "", now); err != nil {
				return err
			}
		}
		// Counted for billing (v1.3, requirement 36): a job's runs by how they ended, the actions that ran
		kind := ""
		switch {
		case k == ActionRuns && (e.Status == RunDone || e.Status == RunFailed):
			kind = billing.ActionPrefix + name
		case k == JobRuns && e.Status == RunDone:
			kind = billing.JobRunsOK
		case k == JobRuns && (e.Status == RunFailed || e.Status == RunRefused):
			kind = billing.JobRunsFailed
		case k == JobRuns && e.Status == RunStopped:
			kind = billing.JobRunsStopped
		}
		if kind == "" {
			return nil
		}
		return billing.Count(ctx, tx, companyID, kind, 1, now)
	})
}

// jobScript says whether the computer may fetch the file as the script of one of its jobs waiting or running.
func jobScript(ctx context.Context, s *store.Store, companyID, computerID string, hash [32]byte) (bool, error) {
	var ok bool
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM job_runs WHERE company_id = $1 AND computer_id = $2 AND script = $3
		                          AND status IN ('waiting', 'running'))`, companyID, computerID, hash[:]).Scan(&ok)
	})
	return ok, err
}

// JobSecrets are the values of the secrets a job of the computer's names (waiting or running): ErrNoRun for
// another. The computer checks each against the hash its verified state has.
func JobSecrets(ctx context.Context, s *store.Store, companyID, computerID, job string) ([]Secret, error) {
	out := []Secret{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT st.signed FROM job_runs r
		                         JOIN statements st ON st.company_id = r.company_id AND st.type = 'job' AND st.job = r.job
		                         WHERE r.company_id = $1 AND r.computer_id = $2 AND r.job = $3 AND r.status IN ('waiting', 'running')`,
			companyID, computerID, job).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoRun
		}
		if err != nil {
			return err
		}
		var signed verify.Signed
		if err := json.Unmarshal(raw, &signed); err != nil {
			return err
		}
		j, err := verify.ParseJob(signed.Statement)
		if err != nil {
			return err
		}
		st, err := listState(ctx, tx, companyID)
		if err != nil || st == nil {
			return err
		}
		out, err = secretValues(ctx, tx, companyID, st, j.Secrets)
		return err
	})
	return out, err
}

// listState is the company's newest state under its newest admin list, parsed (nil: none signed under it yet: after
// a new admin list, no secret is given until a state is signed again).
func listState(ctx context.Context, tx pgx.Tx, companyID string) (*verify.State, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
	                           AND admins = (SELECT max(sequence) FROM admin_lists WHERE company_id = $1)
	                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parsedState(raw)
}

// secretValues are the values of the secrets named, by the hashes the state has for them (the computer checks them
// against its own), each once; one the state or the server doesn't have left out.
func secretValues(ctx context.Context, tx pgx.Tx, companyID string, st *verify.State, names []string) ([]Secret, error) {
	out := []Secret{}
	for _, name := range names {
		if slices.ContainsFunc(out, func(s Secret) bool { return s.Name == name }) {
			continue
		}
		h, err := hex.DecodeString(st.Secrets[name])
		if err != nil || len(h) == 0 {
			continue
		}
		sec := Secret{Name: name}
		err = tx.QueryRow(ctx, `SELECT salt, value FROM secrets WHERE company_id = $1 AND hash = $2`, companyID, h).Scan(&sec.Salt, &sec.Value)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, sec)
	}
	return out, nil
}

// WorkSecrets are the values of the SNMP secrets a monitoring given to the computer names for its devices (v1.4, part
// 38b-2): ErrNoRun when no monitoring of that id is given to the computer now (not expired at now, given after
// givenAfter: the time it has to give its checks back). Only to a computer the state under the newest admin list lists,
// with monitoring on in the work's network, and only those the state lists there; the computer checks each against
// the hash its verified state has, and that its state lists it there too.
func WorkSecrets(ctx context.Context, s *store.Store, companyID, computerID, work string, now, givenAfter time.Time) ([]Secret, error) {
	out := []Secret{}
	if len(work) != 36 || uuid.Validate(work) != nil {
		return nil, ErrNoRun
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var networkID string
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT network_id::text, asked FROM network_work
		                         WHERE company_id = $1 AND id = $2 AND computer_id = $3 AND status = 'given' AND kind = $4
		                           AND expires > $5 AND given_at > $6`,
			companyID, strings.ToLower(work), computerID, agentproto.WorkMonitor, now, givenAfter).Scan(&networkID, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoRun
		}
		if err != nil {
			return err
		}
		var asked []agentproto.Watched
		if err := json.Unmarshal(raw, &asked); err != nil {
			return err
		}
		st, err := listState(ctx, tx, companyID)
		if err != nil || st == nil {
			return err
		}
		n := st.Network(networkID)
		if n == nil || !n.Monitoring || !st.ViewOf(computerID).Listed {
			return nil
		}
		var names []string
		for _, d := range asked {
			if d.SNMP != "" && slices.Contains(n.SNMP, d.SNMP) {
				names = append(names, d.SNMP)
			}
		}
		out, err = secretValues(ctx, tx, companyID, st, names)
		return err
	})
	return out, err
}

// RunInfo is a run of a job as the panel shows it, to one of the company's members.
type RunInfo struct {
	Computer           string
	Status             string // waiting, running, done, failed, expired, refused, stopped
	Expires            time.Time
	StartedAt, EndedAt *time.Time
	ExitCode           *int
	TookMs             *int64
	Reason, Output     string
	OutputCut          bool
}

// Runs are a job's runs, for one of the company's members: a run still waiting past its time shows expired.
func Runs(ctx context.Context, s *store.Store, accountID, companyID, job string, now time.Time) ([]RunInfo, error) {
	var out []RunInfo
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT computer_id, status, expires, started_at, ended_at, exit_code, took_ms, reason, output, output_cut
		                            FROM job_runs WHERE company_id = $1 AND job = $2 ORDER BY computer_id`, companyID, job)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (RunInfo, error) {
			var ri RunInfo
			err := r.Scan(&ri.Computer, &ri.Status, &ri.Expires, &ri.StartedAt, &ri.EndedAt, &ri.ExitCode, &ri.TookMs, &ri.Reason,
				&ri.Output, &ri.OutputCut)
			if ri.Status == "waiting" && !now.Before(ri.Expires) {
				ri.Status = "expired"
			}
			return ri, err
		})
		return err
	})
	return out, err
}

// EmployeeRun is the newest run of a library item for an employee on a computer and account (v1.3, 31b), as Runs
// shows it, with its job's values.
type EmployeeRun struct {
	Job    string
	Values map[string]string
	RunInfo
}

// RunKey is how EmployeeRuns keys a run: its computer and its value "account" (Windows' names don't tell case).
func RunKey(computer, account string) string { return computer + "\x00" + strings.ToLower(account) }

// EmployeeRuns are the newest run of the library's item for the employee (their id, 32 hex digits) on each computer
// and account (RunKey), for one of the company's administrators.
func EmployeeRuns(ctx context.Context, s *store.Store, accountID, companyID, employee, item string, now time.Time) (map[string]EmployeeRun, error) {
	out := map[string]EmployeeRun{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		// The newest first: the first of each key kept (the key's case folded in Go, as the page's)
		rows, err := tx.Query(ctx, `SELECT job, job_values, computer_id, status, expires, started_at, ended_at, exit_code, took_ms, reason
		                            FROM job_runs WHERE company_id = $1 AND employee = $2 AND item = $3 AND employee <> ''
		                            ORDER BY seq DESC`, companyID, employee, item)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r EmployeeRun
			if err := rows.Scan(&r.Job, &r.Values, &r.Computer, &r.Status, &r.Expires, &r.StartedAt, &r.EndedAt, &r.ExitCode,
				&r.TookMs, &r.Reason); err != nil {
				return err
			}
			if r.Status == "waiting" && !now.Before(r.Expires) {
				r.Status = "expired"
			}
			if k := RunKey(r.Computer, r.Values["account"]); out[k].Job == "" {
				out[k] = r
			}
		}
		return rows.Err()
	})
	return out, err
}

// Ended is a run that ended: by itself (done, failed) or not (expired, refused, stopped).
func (r RunInfo) Ended() bool { return r.Status != "waiting" && r.Status != "running" }

// ExitText is its exit code as text ("" for none).
func (r RunInfo) ExitText() string {
	if r.ExitCode == nil {
		return ""
	}
	return strconv.Itoa(*r.ExitCode)
}

// Succeeded is a run that ended with exit code 0.
func (r RunInfo) Succeeded() bool {
	return r.Status == RunDone && r.ExitCode != nil && *r.ExitCode == 0
}

// RunCounts are, for each of the company's jobs, how many of its runs are in each status (as Runs shows them), for
// one of its members.
func RunCounts(ctx context.Context, s *store.Store, accountID, companyID string, now time.Time) (map[string]map[string]int, error) {
	out := map[string]map[string]int{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT job, CASE WHEN status = 'waiting' AND expires <= $2 THEN 'expired' ELSE status END, count(*)
		                            FROM job_runs WHERE company_id = $1 GROUP BY 1, 2`, companyID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var job, status string
			var n int
			if err := rows.Scan(&job, &status, &n); err != nil {
				return err
			}
			if out[job] == nil {
				out[job] = map[string]int{}
			}
			out[job][status] = n
		}
		return rows.Err()
	})
	return out, err
}
