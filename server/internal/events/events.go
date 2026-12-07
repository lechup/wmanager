// Package events keeps the computers' security events (v1.2, requirement 29; decided 2026-12-05, docs/v1.2.md "29
// Security events"): what each computer reads from Windows' event logs and gives the server, only its kind's fields,
// at most agentproto.MaxEventsHour an hour (the rest counted by kind), kept Keep; and the stretches of a log it lost.
package events

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/store"
)

// Keep is how long events are kept (until v1.3's retention says otherwise).
const Keep = 365 * 24 * time.Hour

// ErrEvents is a send the server doesn't take: none of it is kept.
var ErrEvents = errors.New("events: not the computer's security events")

// Taken is what the server kept of a send: the events new to it (Kept), and those dropped over the hour's limit.
type Taken struct {
	Kept    []agentproto.SecurityEvent
	Dropped map[string]int
}

// Take keeps a computer's events: each checked (one that isn't refuses the send), a record given before kept once,
// at most agentproto.MaxEventsHour in the last hour (the rest counted by kind, with those the computer says it
// dropped), and the stretches of its logs it lost. One send of a computer at a time (its row locked).
func Take(ctx context.Context, s *store.Store, c computers.Computer, evs []agentproto.SecurityEvent, dropped map[string]int,
	lost []agentproto.LostEvents, now time.Time) (Taken, error) {
	out := Taken{Dropped: map[string]int{}}
	if len(evs) > agentproto.MaxEventsBatch || len(lost) > len(agentproto.EventLogs) || len(dropped) > len(agentproto.EventFields) {
		return out, fmt.Errorf("%w: more than a send takes", ErrEvents)
	}
	for i, e := range evs {
		if err := agentproto.CheckEvent(e, now); err != nil {
			return out, fmt.Errorf("%w: event #%d: %w", ErrEvents, i+1, err)
		}
	}
	for k, n := range dropped {
		if _, ok := agentproto.EventFields[k]; !ok || n < 0 || n > 1_000_000 {
			return out, fmt.Errorf("%w: a count of dropped events", ErrEvents)
		}
	}
	for _, l := range lost {
		if !slices.Contains(agentproto.EventLogs, l.Log) || l.From <= 0 || l.To < l.From {
			return out, fmt.Errorf("%w: a stretch lost", ErrEvents)
		}
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM computers WHERE id = $1 FOR NO KEY UPDATE`, c.ID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM security_events WHERE computer_id = $1 AND received_at > $2`,
			c.ID, now.Add(-time.Hour)).Scan(&n); err != nil {
			return err
		}
		room := max(agentproto.MaxEventsHour-n, 0)
		for _, e := range evs {
			if room == 0 {
				out.Dropped[e.Kind]++
				continue
			}
			fields, err := json.Marshal(e.Fields)
			if err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `INSERT INTO security_events (company_id, computer_id, kind, at, log, event_id, record, fields, received_at)
			                          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (computer_id, log, record) DO NOTHING`,
				c.Company, c.ID, e.Kind, e.At, e.Log, e.ID, e.Record, fields, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				out.Kept = append(out.Kept, e)
				room--
			}
		}
		for k, v := range dropped {
			out.Dropped[k] += v
		}
		hour := now.UTC().Truncate(time.Hour)
		for _, k := range slices.Sorted(maps.Keys(out.Dropped)) {
			if out.Dropped[k] == 0 {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO security_event_drops (company_id, computer_id, hour, kind, count) VALUES ($1, $2, $3, $4, $5)
			                           ON CONFLICT (computer_id, hour, kind) DO UPDATE SET count = security_event_drops.count + EXCLUDED.count`,
				c.Company, c.ID, hour, k, out.Dropped[k]); err != nil {
				return err
			}
		}
		for _, l := range lost {
			if _, err := tx.Exec(ctx, `INSERT INTO security_event_gaps (company_id, computer_id, log, first, last, received_at)
			                           VALUES ($1, $2, $3, $4, $5, $6)`, c.Company, c.ID, l.Log, l.From, l.To, now); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// Prune removes the events, counts and stretches kept past Keep, in the server's own work.
func Prune(ctx context.Context, tx pgx.Tx, now time.Time) error {
	for _, q := range []string{`DELETE FROM security_events WHERE received_at < $1`, `DELETE FROM security_event_drops WHERE hour < $1`,
		`DELETE FROM security_event_gaps WHERE received_at < $1`} {
		if _, err := tx.Exec(ctx, q, now.Add(-Keep)); err != nil {
			return err
		}
	}
	return nil
}
