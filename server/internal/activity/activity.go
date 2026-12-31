// Package activity keeps the statistics of the computers' use (v1.5, requirement 44; docs/v1.5.md, "On the server"):
// each person's day on a computer as the computer summed it, and each computer's own day (its power), the one the
// computer made last kept; deleted 90 days after their day (Prune, by the retention keeper). Only the server's own
// code reads them, after its check of the right "statistics" (part 44c-3): neither the API's tokens nor the event
// receivers get them.
package activity

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/store"
)

// ErrDay is a day the server doesn't take: not as the computers give it.
var ErrDay = errors.New("activity: not a computer's day")

// ErrBusy is a computer past MaxHour days kept in the last hour: to give again later.
var ErrBusy = errors.New("activity: the computer gave many days this hour: give it again later")

// The bounds of a computer's days: MaxHour kept (each new or in place of one) an hour, MaxPeople people's a date, a
// rev at most MaxAhead after the server's time (else the day it names would stay as it is).
const (
	MaxHour   = 300
	MaxPeople = 200
	MaxAhead  = 24 * time.Hour
)

// Sums is what a person's day holds besides its active time, its hours and its time not gathered (the column sums).
type Sums struct {
	Programs      []agentproto.ActivityProgram `json:"programs"`
	OtherPrograms int64                        `json:"other_programs_ms"`
	Titles        []agentproto.ActivityTitle   `json:"titles"`
	OtherTitles   int64                        `json:"other_titles_ms"`
	Started       []agentproto.ActivityStarted `json:"started"`
	OtherStarted  int64                        `json:"other_started"`
	Prints        []agentproto.ActivityPrints  `json:"prints"`
	OtherPrints   agentproto.ActivityPrints    `json:"other_prints"`
	Network       []agentproto.ActivityNetwork `json:"network"`
	OtherNetwork  agentproto.ActivityNetwork   `json:"other_network"`
}

// Take keeps a computer's day (agentproto.CheckActivityDay), in place of the one it gave before unless that one was
// made later (its rev), fitted to the limits first (agentproto.NormalActivityDay) and each of its lists the most first
// (sorted: a page may read each day's first ones only, ComputerDayPrograms): false when not kept, a day made
// before the one kept, older than the server keeps, of an employee not on the computer's company's list, or of one
// past MaxPeople on the date; ErrBusy past MaxHour. The computer's id and its company's, from its signed call.
func Take(ctx context.Context, s *store.Store, companyID, computerID string, in agentproto.ActivitySend, now time.Time) (bool, error) {
	if in.Rev <= 0 || in.Rev > now.Add(MaxAhead).UnixMilli() {
		return false, fmt.Errorf("%w: its rev", ErrDay)
	}
	d := agentproto.NormalActivityDay(in.Day)
	sorted(&d)
	if err := agentproto.CheckActivityDay(d, now); errors.Is(err, agentproto.ErrActivityOld) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("%w: %w", ErrDay, err)
	}
	kept := false
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var hour int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM activity_days WHERE company_id = $1 AND computer_id = $2 AND received_at > $3)
		                                 + (SELECT count(*) FROM activity_power WHERE company_id = $1 AND computer_id = $2 AND received_at > $3)`,
			companyID, computerID, now.Add(-time.Hour)).Scan(&hour); err != nil {
			return err
		}
		if hour >= MaxHour {
			return ErrBusy
		}
		if d.Employee == "" {
			power, err := json.Marshal(d.Power)
			if err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `INSERT INTO activity_power (company_id, computer_id, day, rev, received_at, power)
			                          VALUES ($1, $2, $3, $4, $5, $6)
			                          ON CONFLICT (company_id, computer_id, day) DO UPDATE SET
			                            rev = EXCLUDED.rev, received_at = EXCLUDED.received_at, power = EXCLUDED.power
			                          WHERE activity_power.rev < EXCLUDED.rev`,
				companyID, computerID, d.Date, in.Rev, now, power)
			kept = err == nil && tag.RowsAffected() == 1
			return err
		}
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM employees WHERE id = $1 AND company_id = $2`, d.Employee, companyID).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // not on the list (any more): nothing of theirs kept
		}
		if err != nil {
			return err
		}
		var people int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM activity_days WHERE company_id = $1 AND computer_id = $2 AND day = $3 AND employee_id <> $4`,
			companyID, computerID, d.Date, d.Employee).Scan(&people); err != nil {
			return err
		}
		if people >= MaxPeople {
			return nil
		}
		sums, err := json.Marshal(Sums{Programs: d.Programs, OtherPrograms: d.OtherPrograms, Titles: d.Titles,
			OtherTitles: d.OtherTitles, Started: d.Started, OtherStarted: d.OtherStarted, Prints: d.Prints,
			OtherPrints: d.OtherPrints, Network: d.Network, OtherNetwork: d.OtherNetwork}) // none: [] (json/v2)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO activity_days (company_id, computer_id, employee_id, day, rev, received_at,
		                            active_ms, not_gathered_ms, hours_ms, sums)
		                          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		                          ON CONFLICT (company_id, computer_id, employee_id, day) DO UPDATE SET rev = EXCLUDED.rev, received_at = EXCLUDED.received_at, active_ms = EXCLUDED.active_ms,
		                            not_gathered_ms = EXCLUDED.not_gathered_ms, hours_ms = EXCLUDED.hours_ms, sums = EXCLUDED.sums
		                          WHERE activity_days.rev < EXCLUDED.rev`,
			companyID, computerID, d.Employee, d.Date, in.Rev, now, d.ActiveMs, d.NotGathered, d.HoursMs[:], sums)
		kept = err == nil && tag.RowsAffected() == 1
		return err
	})
	return kept, err
}

// Prune removes a company's days, the people's and the computers', older than the server keeps
// (agentproto.ActivityKeep), how many (retention.Keeper, once a day a company).
func Prune(ctx context.Context, tx pgx.Tx, companyID string, now time.Time) (int64, error) {
	cut := now.UTC().Truncate(24 * time.Hour).Add(-agentproto.ActivityKeep).Format(time.DateOnly)
	tag, err := tx.Exec(ctx, `DELETE FROM activity_days WHERE company_id = $1 AND day < $2`, companyID, cut)
	if err != nil {
		return 0, err
	}
	n := tag.RowsAffected()
	tag, err = tx.Exec(ctx, `DELETE FROM activity_power WHERE company_id = $1 AND day < $2`, companyID, cut)
	return n + tag.RowsAffected(), err
}

// sorted puts each of a day's lists the most first (the programs and page titles by time, the programs started by
// count, the prints by pages and jobs, the network by bytes), the same ones by their names.
func sorted(d *agentproto.ActivityDay) {
	slices.SortStableFunc(d.Programs, func(a, b agentproto.ActivityProgram) int {
		return cmp.Or(cmp.Compare(b.Ms, a.Ms), strings.Compare(a.Program, b.Program), strings.Compare(a.Kind, b.Kind), strings.Compare(a.App, b.App))
	})
	slices.SortStableFunc(d.Titles, func(a, b agentproto.ActivityTitle) int {
		return cmp.Or(cmp.Compare(b.Ms, a.Ms), strings.Compare(a.Title, b.Title), strings.Compare(a.Browser, b.Browser))
	})
	slices.SortStableFunc(d.Started, func(a, b agentproto.ActivityStarted) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Program, b.Program), cmp.Compare(btoi(a.Windows), btoi(b.Windows)))
	})
	slices.SortStableFunc(d.Prints, func(a, b agentproto.ActivityPrints) int {
		return cmp.Or(cmp.Compare(b.Pages, a.Pages), cmp.Compare(b.Jobs, a.Jobs), strings.Compare(a.Printer, b.Printer))
	})
	slices.SortStableFunc(d.Network, func(a, b agentproto.ActivityNetwork) int {
		return cmp.Or(cmp.Compare(b.SentBytes+b.RecvBytes, a.SentBytes+a.RecvBytes), strings.Compare(a.Program, b.Program))
	})
}
