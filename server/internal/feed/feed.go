// Package feed is the company's events (v1.3, requirement 21a; docs/server.md "The company's events"): what the event
// receivers send. Triggers of the database write them, unnumbered, in the transactions that make them (migration
// 00042); Number gives them the company's numbers after the commit, in the order they are seen committed, so a reader
// going on from the last number it got never skips one. They are kept Keep.
package feed

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
)

// Keep is how long the company's events are kept for the receivers (decided 2026-12-09): one further behind gets a
// gap.
const Keep = 7 * 24 * time.Hour

// The events' types.
const (
	Alert    = "alert"    // an alert started or ended
	Audit    = "audit"    // an entry of the audit log, with its hash
	Security = "security" // a security event
	Computer = "computer" // a computer enrolled, removed, a lost one's step
	Company  = "company"  // the company's removal announced or withdrawn, the company closed (26c)
	Run      = "run"      // a job's or an action's run ended
	Report   = "report"   // a monthly compliance report made
)

// Event is one of the company's events.
type Event struct {
	Seq  int64          `json:"seq"`
	At   time.Time      `json:"at"`
	Type string         `json:"type"`
	Kind string         `json:"kind"`
	Data jsontext.Value `json:"data"`
}

// MaxNumber is the most events one numbering takes for a company: the rest the next one.
const MaxNumber = 10000

// Number gives the company's events added and committed since the last numbering their numbers, under its row of
// company_event_heads: two servers numbering side by side do it one after the other. It returns how many it numbered.
func Number(ctx context.Context, s *store.Store, companyID string) (int, error) {
	n := 0
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO company_event_heads (company_id) VALUES ($1) ON CONFLICT DO NOTHING`, companyID); err != nil {
			return err
		}
		var head int64
		if err := tx.QueryRow(ctx, `SELECT seq FROM company_event_heads WHERE company_id = $1 FOR UPDATE`, companyID).Scan(&head); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id FROM company_events WHERE company_id = $1 AND seq IS NULL ORDER BY id LIMIT $2 FOR UPDATE`,
			companyID, MaxNumber)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil || len(ids) == 0 {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE company_events e SET seq = $2 + n.i
		                           FROM unnest($1::bigint[]) WITH ORDINALITY AS n(id, i) WHERE e.id = n.id`, ids, head); err != nil {
			return err
		}
		n = len(ids)
		_, err = tx.Exec(ctx, `UPDATE company_event_heads SET seq = $2 WHERE company_id = $1`, companyID, head+int64(n))
		return err
	})
	return n, err
}

// NumberAll numbers the events of every company that has some unnumbered.
func NumberAll(ctx context.Context, s *store.Store) error {
	var companies []string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT company_id FROM company_events WHERE seq IS NULL`)
		if err != nil {
			return err
		}
		companies, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		return err
	}
	var errs []error
	for _, c := range companies {
		if _, err := Number(ctx, s, c); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// After is the company's numbered events after seq, oldest first, at most limit, and the first number it still keeps
// (when none is kept, the one it gives next): a reader whose seq is below it less one missed the ones between (a gap).
func After(ctx context.Context, s *store.Store, companyID string, seq int64, limit int) ([]Event, int64, error) {
	var out []Event
	var first int64
	err := s.TxWith(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT min(seq) FROM company_events WHERE company_id = $1 AND seq IS NOT NULL),
		                                           (SELECT seq FROM company_event_heads WHERE company_id = $1) + 1, 1)`,
			companyID).Scan(&first); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT seq, added, type, kind, data FROM company_events
		                            WHERE company_id = $1 AND seq > $2 ORDER BY seq LIMIT $3`, companyID, seq, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Event, error) {
			var e Event
			var data []byte
			err := r.Scan(&e.Seq, &e.At, &e.Type, &e.Kind, &data)
			e.Data = data
			return e, err
		})
		return err
	})
	return out, first, err
}

// AfterOf is After for the types given (nil: all), and the newest number given (top): a reader of those types only has
// read up to top once fewer than limit come. A closed company's (v1.3, requirement 26c) stop at its event "closed",
// the last a reader gets: its number (0 while it isn't numbered yet, or no longer kept), nil for a company not closed;
// read in the same snapshot as the events.
func AfterOf(ctx context.Context, s *store.Store, companyID string, seq int64, types []string, limit int) (evs []Event,
	first, top int64, stop *int64, err error) {
	err = s.TxWith(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT min(seq) FROM company_events WHERE company_id = $1 AND seq IS NOT NULL),
		                                           (SELECT seq FROM company_event_heads WHERE company_id = $1) + 1, 1),
		                                  coalesce((SELECT max(seq) FROM company_events WHERE company_id = $1 AND seq IS NOT NULL), 0),
		                                  (SELECT `+StopSQL+` FROM companies c WHERE c.id = $1)`,
			companyID).Scan(&first, &top, &stop); err != nil {
			return err
		}
		if stop != nil {
			top = min(top, *stop)
		}
		rows, err := tx.Query(ctx, `SELECT seq, added, type, kind, data FROM company_events
		                            WHERE company_id = $1 AND seq > $2 AND ($3::text[] IS NULL OR type = ANY($3)) AND seq <= coalesce($5, seq)
		                            ORDER BY seq LIMIT $4`, companyID, seq, types, limit, stop)
		if err != nil {
			return err
		}
		evs, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Event, error) {
			var e Event
			var data []byte
			err := r.Scan(&e.Seq, &e.At, &e.Type, &e.Kind, &data)
			e.Data = data
			return e, err
		})
		return err
	})
	return evs, first, top, stop, err
}

// StopSQL is, for the row c of companies, the number of a closed company's event "closed" (AfterOf's stop).
const StopSQL = `CASE WHEN c.closed_at IS NOT NULL THEN coalesce((SELECT max(e.seq) FROM company_events e WHERE e.company_id = c.id
	AND e.seq IS NOT NULL AND e.type = 'company' AND e.kind = 'closed'), 0) END`

// Prune deletes the company's events added before the time given, in the transaction (the retention's keeper's): those
// numbered up to the newest number of one added before it, so what is kept is the numbers from one on, and a reader
// behind is told by the first one kept (an event added earlier but committed later, numbered after one kept, stays).
func Prune(ctx context.Context, tx pgx.Tx, companyID string, before time.Time) (int64, error) {
	tag, err := tx.Exec(ctx, `DELETE FROM company_events WHERE company_id = $1 AND seq IS NOT NULL
	                            AND seq <= (SELECT max(seq) FROM company_events
	                                        WHERE company_id = $1 AND seq IS NOT NULL AND added < $2)`, companyID, before)
	return tag.RowsAffected(), err
}

// Loop numbers the companies' events every while, until the context ends.
func Loop(ctx context.Context, s *store.Store, every time.Duration, log *slog.Logger) {
	for {
		if err := NumberAll(ctx, s); err != nil && ctx.Err() == nil && log != nil {
			log.Warn("numbering the companies' events", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}
