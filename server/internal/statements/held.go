package statements

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// Held is what a computer held that is to be changed once it is lost (v1.2, requirement 30; decided 2026-12-05,
// docs/v1.2.md "Its secrets and actions"): the secrets its groups' scripts declare (Wi-Fi, VPN, scripts'), its package
// sources' passwords, the secrets of the signed jobs it was given, its groups' .pfx files, and its WireGuard tunnels
// (their keys are on the VPN server). By the state it applied (as it reported) and the newest state that names it,
// both: a state signed since may have taken it out of its groups. Each list sorted.
type Held struct {
	Secrets    []string
	Sources    []string
	JobSecrets []string
	Pfx        []string
	Tunnels    []string
}

// heldStates is how many of the company's newest states are looked through for the newest naming the computer.
const heldStates = 50

// HeldOf is what the computer held, for one of the company's administrators.
func HeldOf(ctx context.Context, s *store.Store, accountID, companyID, computerID string) (Held, error) {
	out := Held{Secrets: []string{}, Sources: []string{}, JobSecrets: []string{}, Pfx: []string{}, Tunnels: []string{}}
	if err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		return member(ctx, tx, accountID, companyID, true)
	}); err != nil {
		return out, err
	}
	var states [][]byte
	jobs := map[string]bool{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// The state it applied, as it reported, when the server has it
		var applied []byte
		err := tx.QueryRow(ctx, `SELECT st.signed FROM statements st JOIN computers c ON c.company_id = st.company_id
		                         WHERE st.company_id = $1 AND c.id = $2 AND st.type = 'state'
		                           AND st.admins = c.applied_admins AND st.serial = c.applied_serial`, companyID, computerID).Scan(&applied)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if applied != nil {
			states = append(states, applied)
		}
		// The newest that names it
		rows, err := tx.Query(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
		                            ORDER BY admins DESC, serial DESC LIMIT $2`, companyID, heldStates)
		if err != nil {
			return err
		}
		newest, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return err
		}
		for _, raw := range newest {
			if st, err := parsedState(raw); err == nil && slices.ContainsFunc(st.Computers, func(c verify.Computer) bool { return c.ID == computerID }) {
				states = append(states, raw)
				break
			}
		}
		// The jobs it was given, whatever became of their runs: a run not told started may have run, its secrets fetched
		rows, err = tx.Query(ctx, `SELECT st.signed FROM job_runs r
		                           JOIN statements st ON st.company_id = r.company_id AND st.type = 'job' AND st.job = r.job
		                           WHERE r.company_id = $1 AND r.computer_id = $2`, companyID, computerID)
		if err != nil {
			return err
		}
		signed, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return err
		}
		for _, b := range signed {
			var js verify.Signed
			if json.Unmarshal(b, &js) != nil {
				continue
			}
			if j, err := verify.ParseJob(js.Statement); err == nil {
				for _, n := range j.Secrets {
					jobs[n] = true
				}
			}
		}
		rows, err = tx.Query(ctx, `SELECT tunnel FROM wireguard_keys WHERE company_id = $1 AND computer_id = $2 ORDER BY tunnel`,
			companyID, computerID)
		if err != nil {
			return err
		}
		out.Tunnels, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return out, err
	}
	out.JobSecrets = slices.Sorted(maps.Keys(jobs))
	secrets, sources, pfx := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, raw := range states {
		st, err := parsedState(raw)
		if err != nil {
			return out, err
		}
		view := st.ViewOf(computerID)
		declared, err := declaredSecrets(ctx, s, companyID, st, view)
		if err != nil {
			return out, err
		}
		maps.Copy(secrets, declared)
		if view.Listed {
			for _, src := range st.Settings.ChocolateySources {
				if src.PasswordSecret != "" {
					sources[src.PasswordSecret] = true
				}
			}
		}
		for p := range st.FilesOf(view) {
			if strings.HasSuffix(strings.ToLower(p), ".pfx") {
				pfx[p] = true
			}
		}
	}
	out.Secrets, out.Sources, out.Pfx = slices.Sorted(maps.Keys(secrets)), slices.Sorted(maps.Keys(sources)), slices.Sorted(maps.Keys(pfx))
	return out, nil
}
