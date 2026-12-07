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
// docs/v1.2.md "Its secrets and actions"), by the company's newest state: the secrets its groups' scripts declare
// (Wi-Fi, VPN, scripts'), its package sources' passwords, the secrets of the signed jobs it ran, its groups' .pfx
// files, and its WireGuard tunnels (their keys are on the VPN server). Each list sorted.
type Held struct {
	Secrets    []string
	Sources    []string
	JobSecrets []string
	Pfx        []string
	Tunnels    []string
}

// HeldOf is what the computer held, for one of the company's administrators.
func HeldOf(ctx context.Context, s *store.Store, accountID, companyID, computerID string) (Held, error) {
	out := Held{Secrets: []string{}, Sources: []string{}, JobSecrets: []string{}, Pfx: []string{}, Tunnels: []string{}}
	if err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		return member(ctx, tx, accountID, companyID, true)
	}); err != nil {
		return out, err
	}
	var raw []byte
	jobs := map[string]bool{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
		                           AND admins = (SELECT max(sequence) FROM admin_lists WHERE company_id = $1)
		                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&raw)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// The jobs it ran (started, whatever their end)
		rows, err := tx.Query(ctx, `SELECT DISTINCT st.signed FROM job_runs r
		                            JOIN statements st ON st.company_id = r.company_id AND st.type = 'job' AND st.job = r.job
		                            WHERE r.company_id = $1 AND r.computer_id = $2 AND r.started_at IS NOT NULL`, companyID, computerID)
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
	if raw == nil {
		return out, nil
	}
	st, err := parsedState(raw)
	if err != nil {
		return out, err
	}
	view := st.ViewOf(computerID)
	declared, err := declaredSecrets(ctx, s, companyID, st, view)
	if err != nil {
		return out, err
	}
	out.Secrets = slices.Sorted(maps.Keys(declared))
	if view.Listed {
		for _, src := range st.Settings.ChocolateySources {
			if src.PasswordSecret != "" && !slices.Contains(out.Sources, src.PasswordSecret) {
				out.Sources = append(out.Sources, src.PasswordSecret)
			}
		}
		slices.Sort(out.Sources)
	}
	for p := range st.FilesOf(view) {
		if strings.HasSuffix(strings.ToLower(p), ".pfx") {
			out.Pfx = append(out.Pfx, p)
		}
	}
	slices.Sort(out.Pfx)
	return out, nil
}
