package events

import (
	"context"
	"encoding/json/v2"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
)

// Stored is a security event as the server keeps it: of a computer (its id, and its name when the event came: the
// computer may be removed since), when Windows logged it and when the server took it, its log, id and record
// (agentproto.RecordOf), and its kind's fields.
type Stored struct {
	Seq          int64
	Computer     string
	ComputerName string
	Kind         string
	At           time.Time
	ReceivedAt   time.Time
	Log          string
	ID           int
	Record       int64
	Fields       map[string]string
}

// Filter chooses events: of the computers listed (nil: all the company's, removed ones' too: an administrator's),
// of one computer and one kind when given, before a place in the list (the newest first: by Windows' time, then the
// order they came), at most Limit (MaxList when 0 or more).
type Filter struct {
	Computers []string
	Computer  string
	Kind      string
	BeforeAt  time.Time
	BeforeSeq int64
	Limit     int
}

// MaxList is the most events a list gives at once.
const MaxList = 200

// List is the company's events the filter chooses, for one of its members (the panel scopes them to the person's
// units, Filter.Computers), the newest first.
func List(ctx context.Context, s *store.Store, accountID, companyID string, f Filter) ([]Stored, error) {
	if f.Limit <= 0 || f.Limit > MaxList {
		f.Limit = MaxList
	}
	if f.Computers != nil && len(f.Computers) == 0 {
		return nil, nil
	}
	var out []Stored
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT seq, computer_id, computer_name, kind, at, received_at, log, event_id, record, fields
			FROM security_events
			WHERE company_id = $1 AND ($2::text[] IS NULL OR computer_id = ANY($2)) AND ($3 = '' OR computer_id = $3)
			  AND ($4 = '' OR kind = $4) AND ($5::timestamptz IS NULL OR (at, seq) < ($5, $6))
			ORDER BY at DESC, seq DESC LIMIT $7`,
			companyID, f.Computers, f.Computer, f.Kind, nullTime(f.BeforeAt), f.BeforeSeq, f.Limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Stored, error) {
			var e Stored
			var fields []byte
			if err := row.Scan(&e.Seq, &e.Computer, &e.ComputerName, &e.Kind, &e.At, &e.ReceivedAt, &e.Log, &e.ID, &e.Record, &fields); err != nil {
				return e, err
			}
			return e, json.Unmarshal(fields, &e.Fields)
		})
		return err
	})
	return out, err
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// Drop is how many events of a kind a computer didn't give, or the server didn't keep, in an hour (over the limit
// an hour, or unreadable).
type Drop struct {
	Computer string
	Hour     time.Time
	Kind     string
	Count    int64
}

// Gap is a stretch of a computer's log lost (rolled over or cleared before it was read; or the log made anew:
// agentproto.LostEvents.Renumbered), and when the server learned of it.
type Gap struct {
	Computer   string
	Log        string
	First      int64
	Last       int64
	ReceivedAt time.Time
}

// Losses are the company's events not kept and stretches lost since the time, of the computers listed (nil: all),
// or of one computer when given, for one of its members: the newest first, at most MaxList each.
func Losses(ctx context.Context, s *store.Store, accountID, companyID string, computers []string, computer string, since time.Time) ([]Drop, []Gap, error) {
	if computers != nil && len(computers) == 0 {
		return nil, nil, nil
	}
	var drops []Drop
	var gaps []Gap
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT computer_id, hour, kind, count FROM security_event_drops
			WHERE company_id = $1 AND ($2::text[] IS NULL OR computer_id = ANY($2)) AND ($3 = '' OR computer_id = $3) AND hour >= $4
			ORDER BY hour DESC, computer_id, kind LIMIT $5`, companyID, computers, computer, since.Truncate(time.Hour), MaxList)
		if err != nil {
			return err
		}
		if drops, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Drop]); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			SELECT computer_id, log, first, last, received_at FROM security_event_gaps
			WHERE company_id = $1 AND ($2::text[] IS NULL OR computer_id = ANY($2)) AND ($3 = '' OR computer_id = $3) AND received_at >= $4
			ORDER BY received_at DESC, seq DESC LIMIT $5`, companyID, computers, computer, since, MaxList)
		if err != nil {
			return err
		}
		gaps, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Gap])
		return err
	})
	return drops, gaps, err
}
