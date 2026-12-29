package statements

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// The actions approved in advance started from the panel (stage 5b): no key, so the server's checks here only spare
// a computer a request it would refuse; the computer checks them all again against its verified state (the action
// for one of its groups, the parameters within their bounds, its runs in the last hour).

// ActionWait is how long a request waits for its computer to take it: an action is for now, not for whenever the
// computer comes back.
const ActionWait = time.Hour

// Errors of starting an action.
var (
	ErrNoStateAction = errors.New("statements: the newest state has no such action")
	ErrNotForThem    = errors.New("statements: a computer the action isn't for (its groups)")
	// ErrLostComputer is a computer marked lost, which runs isolation only (v1.2): one the action isn't for, too
	ErrLostComputer = fmt.Errorf("%w: a computer marked lost runs isolation only", ErrNotForThem)
	ErrActionParam  = errors.New("statements: the action's parameters")
	ErrTooOften     = errors.New("statements: the action ran as often as it may this hour")
	// ErrNotWakeTarget is a computer to wake the wake action may not wake, or not the starter's (v1.4): one the action
	// isn't for, too
	ErrNotWakeTarget = fmt.Errorf("%w: a computer to wake the wake action may not wake, or not the starter's", ErrNotForThem)
	// ErrRemovedComputer is a computer the newest state lists but the server no longer has (removed since the state
	// was signed): one the action isn't for, too
	ErrRemovedComputer = fmt.Errorf("%w: a computer removed from the server since the state was signed", ErrNotForThem)
)

// ActionDelivery is an action's run handed to a computer: its place in the order (seq), its id, the action, its
// parameters and when it was asked.
type ActionDelivery struct {
	Seq         int64             `json:"seq"`
	ID          string            `json:"id"`
	Action      string            `json:"action"`
	Params      map[string]string `json:"params"`
	RequestedAt time.Time         `json:"requested_at"`
}

// StartAction asks the computers for a run of the newest state's action, for one of the company's administrators:
// each computer the action is for (one of its groups), the parameters within their bounds, and the action's runs
// on it in the last hour fewer than its limit. It returns the run's id.
func StartAction(ctx context.Context, s *store.Store, accountID, companyID, action string, computers []string,
	params map[string]string, now time.Time) (string, error) {
	return StartActionBy(ctx, s, Starter{Account: accountID}, companyID, action, computers, params, now)
}

// Starter is who starts an action: an account of the company (an administrator, or a person with the right
// "actions" for their units), or an API token (v1.3, requirement 22b), whose right the API checked: the actions it
// names, on the computers of its units.
type Starter struct {
	Account string
	Token   *TokenStarter
}

// TokenStarter is an API token as an action's start sees it.
type TokenStarter struct {
	ID, Name, MadeBy string
	Actions          []string                   // the actions it may start
	May              func(computer string) bool // a computer of its units
}

// ErrNotTokens is an action an API token doesn't name.
var ErrNotTokens = errors.New("statements: an action the token may not start")

// StartActionBy is StartAction by a starter.
func StartActionBy(ctx context.Context, s *store.Store, by Starter, companyID, action string, computers []string,
	params map[string]string, now time.Time) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	raw, err := json.Marshal(params)
	if err != nil {
		return "", err
	}
	tokenID := ""
	if by.Token != nil {
		tokenID = by.Token.ID
	}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// An administrator, or a person with the right "actions", for the computers of their units only; a token, the
		// actions it names on the computers of its units
		may := func(string) bool { return false }
		if by.Token != nil {
			// (isolation and its lifting never, whatever a token names)
			if !slices.Contains(by.Token.Actions, action) || action == LostAction || action == ReleaseAction {
				return ErrNotTokens
			}
			may = by.Token.May
		} else {
			sc, err := scopeOf(ctx, tx, by.Account, companyID)
			if err != nil {
				return err
			}
			if !sc.Any(RightActions) {
				return ErrNotAdmin
			}
			may = func(c string) bool { return sc.May(RightActions, c) }
		}
		var signed []byte // the newest state, as NewestState (the panel's page) has it
		err = tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
		                        ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&signed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoStateAction
		}
		if err != nil {
			return err
		}
		st, err := parsedState(signed)
		if err != nil {
			return err
		}
		a := st.Action(action)
		if a == nil {
			return ErrNoStateAction
		}
		if err := a.CheckParams(params); err != nil {
			return fmt.Errorf("%w: %w", ErrActionParam, err)
		}
		computers = slices.Compact(slices.Sorted(slices.Values(computers))) // each once
		if len(computers) == 0 {
			return ErrNotForThem
		}
		// The wake action's computer to wake (v1.4, part 17): one the action may wake (the computers check it too)
		// and the starter's as much as its senders (requirement 24: a person's units, a token's), not a sender
		if a.Name == verify.WakeAction {
			target := params[verify.ParamComputer]
			if !st.MayTarget(a, target) || !may(target) || slices.Contains(computers, target) {
				return ErrNotWakeTarget
			}
		}
		for _, c := range computers {
			if !slices.ContainsFunc(st.Computers, func(x verify.Computer) bool { return x.ID == c }) || !a.MayRun(st.ViewOf(c).Groups) ||
				may == nil || !may(c) {
				return ErrNotForThem
			}
			// A computer marked lost runs isolation only (v1.2, requirement 30); one removed since the state was signed
			// none (no run would be made for it: not "started" on it in the audit log)
			var lost bool
			// (the computer's row locked: starts side by side count its runs this hour one after the other)
			err := tx.QueryRow(ctx, `SELECT lost IS NOT NULL FROM computers WHERE company_id = $1 AND id = $2 FOR UPDATE`, companyID, c).
				Scan(&lost)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrRemovedComputer
			}
			if err != nil {
				return err
			}
			if lost && action != LostAction {
				return ErrLostComputer
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM action_runs WHERE company_id = $1 AND computer_id = $2 AND action = $3
			                              AND requested_at > $4 AND status NOT IN ('refused', 'expired')`,
				companyID, c, action, now.Add(-time.Hour)).Scan(&n); err != nil {
				return err
			}
			if n >= a.PerHour {
				return ErrTooOften
			}
			tag, err := tx.Exec(ctx, `INSERT INTO action_runs (company_id, id, computer_id, action, params, requested_by,
			                                                  requested_by_token, requested_at, expires)
			                          SELECT $1, $2, id, $3, $4, nullif($5, '')::uuid, nullif($6, '')::uuid, $7, $8 FROM computers
			                          WHERE company_id = $1 AND id = $9`,
				companyID, id, action, raw, by.Account, tokenID, now, now.Add(ActionWait), c)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 { // (its row locked above: not met)
				return fmt.Errorf("statements: no run made for computer %s", c)
			}
		}
		actor, details := "account:"+by.Account, map[string]any{"action": action, "id": id, "computers": len(computers), "params": params}
		if by.Token != nil {
			actor, details["token_name"], details["token_made_by"] = "token:"+by.Token.ID, by.Token.Name, by.Token.MadeBy
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, actor, "action.started", details)
		return err
	})
	return id, err
}

// WaitingActions are the actions' runs waiting for the computer, after the one it was handed last; one waiting past
// ActionWait is marked expired.
func WaitingActions(ctx context.Context, s *store.Store, companyID, computerID string, after int64, now time.Time) ([]ActionDelivery, error) {
	out := []ActionDelivery{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE action_runs SET status = 'expired' WHERE company_id = $1 AND computer_id = $2
		                             AND status = 'waiting' AND expires <= $3`, companyID, computerID, now); err != nil {
			return err
		}
		// To a computer marked lost, isolation only (v1.2, requirement 30): the others wait, and expire
		rows, err := tx.Query(ctx, `SELECT seq, id, action, params, requested_at FROM action_runs
		                            WHERE company_id = $1 AND computer_id = $2 AND status = 'waiting' AND seq > $3
		                              AND (action = $5 OR NOT EXISTS (SELECT 1 FROM computers c WHERE c.id = $2 AND c.lost IS NOT NULL))
		                            ORDER BY seq LIMIT $4`, companyID, computerID, after, MaxDelivered, LostAction)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d ActionDelivery
			var raw []byte
			if err := rows.Scan(&d.Seq, &d.ID, &d.Action, &raw, &d.RequestedAt); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &d.Params); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// ActionRun is an action's run as the panel shows it.
type ActionRun struct {
	RunInfo
	ID, Action  string
	Params      map[string]string
	RequestedAt time.Time
}

// ActionRunsOf are the company's newest actions' runs (at most 200; one id's alone when id isn't ""), for one of its
// members: a run waiting past its time shows expired.
func ActionRunsOf(ctx context.Context, s *store.Store, accountID, companyID, id string, now time.Time) ([]ActionRun, error) {
	var out []ActionRun
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, action, params, requested_at, computer_id, status, expires, started_at, ended_at,
		                                   exit_code, took_ms, reason, output, output_cut
		                            FROM action_runs WHERE company_id = $1 AND ($2 = '' OR id = $2)
		                            ORDER BY requested_at DESC, computer_id LIMIT 200`, companyID, id)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, actionRunOf(now))
		return err
	})
	return out, err
}

// actionRunOf reads an action's run as ActionRunsOf selects it: one waiting past its time expired.
func actionRunOf(now time.Time) pgx.RowToFunc[ActionRun] {
	return func(r pgx.CollectableRow) (ActionRun, error) {
		var ar ActionRun
		var raw []byte
		err := r.Scan(&ar.ID, &ar.Action, &raw, &ar.RequestedAt, &ar.Computer, &ar.Status, &ar.Expires, &ar.StartedAt,
			&ar.EndedAt, &ar.ExitCode, &ar.TookMs, &ar.Reason, &ar.Output, &ar.OutputCut)
		if err == nil {
			err = json.Unmarshal(raw, &ar.Params)
		}
		if ar.Status == "waiting" && !now.Before(ar.Expires) {
			ar.Status = "expired"
		}
		return ar, err
	}
}

// WakeRunsOf are the wake action's runs asked to wake the computer within ActionWait, newest first, for one of the
// company's members (v1.4, part 17c: its page shows them, and waits for its first poll after).
func WakeRunsOf(ctx context.Context, s *store.Store, accountID, companyID, target string, now time.Time) ([]ActionRun, error) {
	var out []ActionRun
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, action, params, requested_at, computer_id, status, expires, started_at, ended_at,
		                                   exit_code, took_ms, reason, output, output_cut
		                            FROM action_runs WHERE company_id = $1 AND action = $2 AND params ->> $3 = $4 AND requested_at > $5
		                            ORDER BY requested_at DESC, id, computer_id LIMIT 50`,
			companyID, verify.WakeAction, verify.ParamComputer, target, now.Add(-ActionWait))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, actionRunOf(now))
		return err
	})
	return out, err
}
