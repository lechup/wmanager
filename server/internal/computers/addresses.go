package computers

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
)

// Where a lost computer is (v1.2, requirement 30; decided 2026-12-05, docs/v1.2.md "30 A lost computer"): the public
// address it contacts the server from while it is marked lost, which the server sees anyway, each change of address
// with its first and last time. Nothing else is collected. Only the company's administrators see them; they are kept
// until AddressKeep after the computer's found or its removal. Behind a proxy the address is the proxy's.

// AddressKeep is how long a lost computer's addresses are kept after its found or its removal.
const AddressKeep = 90 * 24 * time.Hour

// AddressEvery is how often the last time of an address a lost computer keeps contacting from is written.
const AddressEvery = time.Minute

// Address is a public address a lost computer contacted the server from, its first and last time.
type Address struct {
	Computer  string
	Name      string // the computer's name when it was seen
	Address   string
	FirstSeen time.Time
	LastSeen  time.Time
	Ended     *time.Time // its found or its removal
}

// NoteAddress keeps the address a computer marked lost contacts the server from: a change of address (or a first one)
// is a new row, the same one its last time (at most every AddressEvery). The rows past AddressKeep are removed. It
// goes by the computer's row, locked and read again: a found or a removal committed since its request was looked
// up leaves no row open (they lock it too), and its requests at once make one row. A computer that changes between
// two addresses (IPv4 and IPv6) makes a row at each change.
func NoteAddress(ctx context.Context, s *store.Store, c Computer, addr string, now time.Time) error {
	if addr == "" {
		return nil
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var lost bool
		err := tx.QueryRow(ctx, `SELECT lost IS NOT NULL FROM computers WHERE id = $1 FOR NO KEY UPDATE`, c.ID).Scan(&lost)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !lost) {
			return nil
		}
		if err != nil {
			return err
		}
		var seq int64
		var last string
		var lastSeen time.Time
		err = tx.QueryRow(ctx, `SELECT seq, address, last_seen FROM computer_addresses WHERE computer_id = $1 AND ended_at IS NULL
		                         ORDER BY seq DESC LIMIT 1`, c.ID).Scan(&seq, &last, &lastSeen)
		switch {
		case err == nil && last == addr:
			if now.Sub(lastSeen) < AddressEvery {
				return nil
			}
			_, err = tx.Exec(ctx, `UPDATE computer_addresses SET last_seen = $2 WHERE seq = $1`, seq, now)
			return err
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO computer_addresses (company_id, computer_id, computer_name, address, first_seen, last_seen)
		                           VALUES ($1, $2, $3, $4, $5, $5)`, c.Company, c.ID, c.Name, addr, now); err != nil {
			return err
		}
		return PruneAddresses(ctx, tx, now)
	})
}

// EndAddresses marks the end of a computer's being lost (its found, or its removal) on its addresses: each is kept
// AddressKeep from then.
func EndAddresses(ctx context.Context, tx pgx.Tx, computerID string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE computer_addresses SET ended_at = $2 WHERE computer_id = $1 AND ended_at IS NULL`, computerID, now)
	return err
}

// PruneAddresses removes the addresses kept past AddressKeep after their end, in the server's own work.
func PruneAddresses(ctx context.Context, tx pgx.Tx, now time.Time) error {
	_, err := tx.Exec(ctx, `DELETE FROM computer_addresses WHERE ended_at < $1`, now.Add(-AddressKeep))
	return err
}

// Addresses are the addresses of the company's lost computers (computerID set: that computer's, also after its
// removal), the newest first, for one of its administrators; none past AddressKeep after their end.
func Addresses(ctx context.Context, s *store.Store, accountID, companyID, computerID string, now time.Time) ([]Address, error) {
	out := []Address{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT computer_id, computer_name, address, first_seen, last_seen, ended_at FROM computer_addresses
		                            WHERE company_id = $1 AND ($2 = '' OR computer_id = $2) AND (ended_at IS NULL OR ended_at >= $3)
		                            ORDER BY seq DESC`, companyID, computerID, now.Add(-AddressKeep))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Address, error) {
			var a Address
			err := r.Scan(&a.Computer, &a.Name, &a.Address, &a.FirstSeen, &a.LastSeen, &a.Ended)
			return a, err
		})
		return err
	})
	return out, err
}
