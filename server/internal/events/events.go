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
	"regexp"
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

// MaxGapsHour is how many stretches lost a computer's sends add in an hour: the rest dropped.
const MaxGapsHour = 12

// SendKeep is how long a send's id is kept: given again within it, it adds nothing.
const SendKeep = 24 * time.Hour

// Taken is what the server kept of a send: the events new to it (Kept), and those dropped over the hour's limit.
type Taken struct {
	Kept    []agentproto.SecurityEvent
	Dropped map[string]int
}

// Take keeps a computer's send (its id, send: 32 hex): each event checked (one that isn't refuses the send), a record
// given before kept once, at most agentproto.MaxEventsHour in the last hour (the rest, new to the server, counted by
// kind with those the computer says it dropped), and the stretches of its logs it lost (MaxGapsHour an hour). A send
// given again (its answer lost) adds no count and no stretch. One send of a computer at a time (its row locked).
func Take(ctx context.Context, s *store.Store, c computers.Computer, send string, evs []agentproto.SecurityEvent, dropped map[string]int,
	lost []agentproto.LostEvents, now time.Time) (Taken, error) {
	out := Taken{Dropped: map[string]int{}}
	if !sendID.MatchString(send) {
		return out, fmt.Errorf("%w: a send's id is 32 lower-case hex", ErrEvents)
	}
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
		if err := agentproto.CheckLost(l); err != nil {
			return out, fmt.Errorf("%w: %w", ErrEvents, err)
		}
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM computers WHERE id = $1 FOR NO KEY UPDATE`, c.ID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO security_event_sends (computer_id, send, received_at) VALUES ($1, $2, $3)
		                          ON CONFLICT DO NOTHING`, c.ID, send, now)
		if err != nil {
			return err
		}
		again := tag.RowsAffected() == 0
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM security_events WHERE computer_id = $1 AND received_at > $2`,
			c.ID, now.Add(-time.Hour)).Scan(&n); err != nil {
			return err
		}
		room := max(agentproto.MaxEventsHour-n, 0)
		for _, e := range evs {
			if room == 0 {
				// Over the limit: counted unless the server has it already (a send given again)
				var one int
				err := tx.QueryRow(ctx, `SELECT 1 FROM security_events WHERE computer_id = $1 AND log = $2 AND record = $3`,
					c.ID, e.Log, e.Record).Scan(&one)
				if errors.Is(err, pgx.ErrNoRows) {
					out.Dropped[e.Kind]++
				} else if err != nil {
					return err
				}
				continue
			}
			fields, err := json.Marshal(e.Fields)
			if err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record,
			                            fields, received_at)
			                          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (computer_id, log, record) DO NOTHING`,
				c.Company, c.ID, c.Name, e.Kind, e.At, e.Log, e.ID, e.Record, fields, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				out.Kept = append(out.Kept, e)
				room--
			}
		}
		if !again {
			for k, v := range dropped {
				out.Dropped[k] += v
			}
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
		if again || len(lost) == 0 {
			return nil
		}
		var gaps int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM security_event_gaps WHERE computer_id = $1 AND received_at > $2`,
			c.ID, now.Add(-time.Hour)).Scan(&gaps); err != nil {
			return err
		}
		for _, l := range lost {
			if gaps >= MaxGapsHour {
				break
			}
			if _, err := tx.Exec(ctx, `INSERT INTO security_event_gaps (company_id, computer_id, log, first, last, received_at)
			                           VALUES ($1, $2, $3, $4, $5, $6)
			                           ON CONFLICT (computer_id, log, first) DO UPDATE SET last = greatest(security_event_gaps.last, EXCLUDED.last)`,
				c.Company, c.ID, l.Log, l.From, l.To, now); err != nil {
				return err
			}
			gaps++
		}
		return nil
	})
	return out, err
}

var sendID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Prune removes the events, counts and stretches kept past Keep, and the sends' ids past SendKeep, in the server's
// own work.
func Prune(ctx context.Context, tx pgx.Tx, now time.Time) error {
	for _, q := range []struct {
		sql    string
		before time.Time
	}{
		{`DELETE FROM security_events WHERE received_at < $1`, now.Add(-Keep)},
		{`DELETE FROM security_event_drops WHERE hour < $1`, now.Add(-Keep)},
		{`DELETE FROM security_event_gaps WHERE received_at < $1`, now.Add(-Keep)},
		{`DELETE FROM security_event_sends WHERE received_at < $1`, now.Add(-SendKeep)},
	} {
		if _, err := tx.Exec(ctx, q.sql, q.before); err != nil {
			return err
		}
	}
	return nil
}
