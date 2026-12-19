package records

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
)

// Each computer's own BIOS password (v1.4, part 33c-2; decided 2026-12-19, docs/v1.4.md "Drivers and BIOS"): its
// agent sends a new one before the library's item bios-password sets it, and the one the BIOS took; the server keeps
// them with the computer's record, which keeps them when the computer goes (a reset, a wipe, its removal), and gives
// the current one to a computer enrolled again that an administrator gave the record. The newer current one stays
// (decided 2026-12-19): a disk restored from a backup gives the agent an older one than its BIOS has, which the server
// answers with its own; a server restored gives the server an older one, which the agent's replaces.

// ErrBIOSPassword is a password not as an agent makes it, a current one without when the BIOS took it, one sent as
// both, or one of an id the server holds with another password.
var ErrBIOSPassword = errors.New("records: not a BIOS password as an agent makes it")

// TakeBIOSPassword takes what a computer's agent sends, in the server's own work: the current one (the BIOS took
// it: the pending one of that id is no longer pending; another, only when the BIOS took it after the server's), a
// pending one (in place of the one before). When the agent asks, holding none, or gives an older current one, it
// gives the agent the record's current and pending one, taking no pending one of the agent's then. A computer marked
// lost changes nothing but that its pending one was taken, and is given none. Each change is audited, the ids only.
func TakeBIOSPassword(ctx context.Context, s *store.Store, companyID, computerID string, in agentproto.BIOSPasswordSend,
	now time.Time) (agentproto.BIOSPasswordAnswer, error) {
	var out agentproto.BIOSPasswordAnswer
	if in.Current != nil && (!in.Current.Valid() || in.Current.Taken.IsZero()) || in.Pending != nil && !in.Pending.Valid() ||
		in.Current != nil && in.Pending != nil && in.Current.ID == in.Pending.ID {
		return out, ErrBIOSPassword
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		record, err := recordOf(ctx, tx, companyID, computerID, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO bios_passwords (record_id, company_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
			record, companyID); err != nil {
			return err
		}
		var held *time.Time // when the BIOS took the current one
		if err := tx.QueryRow(ctx, `SELECT current_id, current_taken, pending_id FROM bios_passwords WHERE record_id = $1 FOR UPDATE`,
			record).Scan(&out.Current, &held, &out.Pending); err != nil {
			return err
		}
		// Marked lost (its mark taken one at a time with this: the record first, as a computer's removal)
		var lost string
		if err := tx.QueryRow(ctx, `SELECT coalesce(lost, '') FROM computers WHERE id = $1 FOR NO KEY UPDATE`, computerID).Scan(&lost); err != nil {
			return err
		}
		note := func(action string, details map[string]any) error {
			details["computer"], details["record"] = computerID, record
			_, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "computer:"+computerID, action, details)
			return err
		}
		// keep keeps a password; one the server holds by its id must be the same
		keep := func(p *agentproto.BIOSPassword) error {
			var had string
			err := tx.QueryRow(ctx, `SELECT password FROM bios_password_values WHERE record_id = $1 AND id = $2`, record, p.ID).Scan(&had)
			if err == nil && had != p.Password {
				return ErrBIOSPassword
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO bios_password_values (record_id, id, password) VALUES ($1, $2, $3)`, record, p.ID, p.Password)
			return err
		}
		give := ""
		if in.Ask && in.Current == nil {
			give = "asked"
		}
		if c := in.Current; c != nil {
			taken := c.Taken.UTC()
			if taken.After(now) { // a clock ahead: not after the server's now
				taken = now
			}
			switch {
			case c.ID == out.Current:
				if err := keep(c); err != nil { // the same
					return err
				}
			case c.ID == out.Pending || lost == "" && (out.Current == "" || held == nil || taken.After(*held)):
				if err := keep(c); err != nil {
					return err
				}
				details := map[string]any{"id": c.ID}
				if c.ID == out.Pending {
					out.Pending = ""
				} else if out.Current != "" {
					details["replaced"] = out.Current // an older one: the server's restored
				}
				out.Current = c.ID
				if _, err := tx.Exec(ctx, `UPDATE bios_passwords SET current_id = $2, current_at = $3, current_taken = $4, pending_id = $5,
				                                  pending_at = CASE WHEN $5 = '' THEN NULL ELSE pending_at END
				                           WHERE record_id = $1`, record, out.Current, now, taken, out.Pending); err != nil {
					return err
				}
				if err := note("bios_password.set", details); err != nil {
					return err
				}
			case lost == "": // the BIOS took the server's after it: the agent's disk restored
				give = "older"
			}
		}
		if give != "" && (out.Current != "" || out.Pending != "") || lost != "" {
			in.Pending = nil // the server's taken first; none from a computer marked lost
		}
		if p := in.Pending; p != nil {
			if err := keep(p); err != nil {
				return err
			}
			if p.ID != out.Pending && p.ID != out.Current { // the current one: an agent that didn't learn it was taken
				out.Pending = p.ID
				if _, err := tx.Exec(ctx, `UPDATE bios_passwords SET pending_id = $2, pending_at = $3 WHERE record_id = $1`,
					record, out.Pending, now); err != nil {
					return err
				}
				if err := note("bios_password.sent", map[string]any{"id": p.ID}); err != nil {
					return err
				}
			}
		}
		// Only the current and the pending one are kept
		if _, err := tx.Exec(ctx, `DELETE FROM bios_password_values WHERE record_id = $1 AND id <> $2 AND id <> $3`,
			record, out.Current, out.Pending); err != nil {
			return err
		}
		if give == "" || lost != "" || out.Current == "" && out.Pending == "" {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT v.id, v.password, CASE WHEN v.id = b.current_id THEN b.current_taken END
		                            FROM bios_password_values v JOIN bios_passwords b ON b.record_id = v.record_id
		                            WHERE v.record_id = $1`, record)
		if err != nil {
			return err
		}
		given, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (agentproto.BIOSPassword, error) {
			var p agentproto.BIOSPassword
			var taken *time.Time
			err := row.Scan(&p.ID, &p.Password, &taken)
			if taken != nil {
				p.Taken = taken.UTC()
			}
			return p, err
		})
		if err != nil {
			return err
		}
		details := map[string]any{"why": give}
		for _, p := range given {
			if p.ID == out.Current {
				out.Given, details["id"] = &p, p.ID
			} else if p.ID == out.Pending {
				out.GivenPending, details["pending"] = &p, p.ID
			}
		}
		return note("bios_password.given", details)
	})
	return out, err
}

// HeldBIOSPassword is the id of the current BIOS password the server holds of a computer ("" none): its poll's answer
// names it, and the agent gives its current one again when it differs. Not said (false) of a computer marked lost,
// which changes none.
func HeldBIOSPassword(ctx context.Context, s *store.Store, computerID string) (string, bool, error) {
	var id, lost string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT coalesce(b.current_id, ''), coalesce(c.lost, '') FROM computers c
		                         LEFT JOIN records r ON r.computer_id = c.id LEFT JOIN bios_passwords b ON b.record_id = r.id
		                         WHERE c.id = $1`, computerID).Scan(&id, &lost)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return id, err == nil && lost == "", err
}

// HoldsBIOSPassword says whether a record holds a BIOS password (a current or a pending one), as one of the company's
// members sees it.
func HoldsBIOSPassword(ctx context.Context, s *store.Store, accountID, companyID, recordID string) (bool, error) {
	var holds bool
	if !isUUID(recordID) {
		return false, nil
	}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bios_passwords WHERE company_id = $1 AND record_id = $2
		                                        AND (current_id <> '' OR pending_id <> ''))`, companyID, recordID).Scan(&holds)
	})
	return holds, err
}

// recordOf is the id of an enrolled computer's record, locked; one made when it has none (every enrolled computer
// has one: part 33c-1; one made meanwhile, as its record's removal puts an empty one in its place, taken).
func recordOf(ctx context.Context, tx pgx.Tx, companyID, computerID string, now time.Time) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM records WHERE company_id = $1 AND computer_id = $2 FOR UPDATE`, companyID, computerID).Scan(&id)
	if !errors.Is(err, pgx.ErrNoRows) {
		return id, err
	}
	err = tx.QueryRow(ctx, `INSERT INTO records (company_id, computer_id, set_at) VALUES ($1, $2, $3)
	                        ON CONFLICT (computer_id) DO NOTHING RETURNING id`, companyID, computerID, now).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `SELECT id FROM records WHERE company_id = $1 AND computer_id = $2 FOR UPDATE`, companyID, computerID).Scan(&id)
	}
	return id, err
}

// moveBIOSPasswords gives the record to the BIOS passwords of the record from (an enrolled computer's own, given up
// for the record it takes), the newer staying: from's current one when the BIOS took it after to's (with from's
// pending one), else to's, with its pending one (whose outcome isn't known: maybe the BIOS's), from's when it has none.
// What moved, for the audit (nil: none).
func moveBIOSPasswords(ctx context.Context, tx pgx.Tx, companyID, from, to string) (map[string]any, error) {
	type state struct {
		cur, pend            string
		curAt, taken, pendAt *time.Time
	}
	read := func(record string) (state, error) {
		var st state
		err := tx.QueryRow(ctx, `SELECT current_id, current_at, current_taken, pending_id, pending_at FROM bios_passwords
		                         WHERE record_id = $1 FOR UPDATE`, record).Scan(&st.cur, &st.curAt, &st.taken, &st.pend, &st.pendAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return st, nil
		}
		return st, err
	}
	f, err := read(from)
	if err != nil || f.cur == "" && f.pend == "" {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO bios_passwords (record_id, company_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		to, companyID); err != nil {
		return nil, err
	}
	t, err := read(to)
	if err != nil {
		return nil, err
	}
	n, moved, kept := t, map[string]any{}, []string{}
	switch {
	case f.cur != "" && (t.cur == "" || f.taken.After(*t.taken)):
		n = f
		moved["current"] = f.cur
		if f.pend != "" {
			moved["pending"] = f.pend
		}
	case f.pend != "" && t.pend == "" && f.pend != t.cur: // to's pending one kept: its outcome not known
		n.pend, n.pendAt = f.pend, f.pendAt
		moved["pending"] = f.pend
		kept = append(kept, t.cur)
	default:
		return nil, nil
	}
	ids := []string{}
	for _, id := range moved {
		ids = append(ids, id.(string))
	}
	if _, err := tx.Exec(ctx, `DELETE FROM bios_password_values WHERE record_id = $1 AND NOT (id = ANY($2))`, to, kept); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE bios_password_values SET record_id = $2 WHERE record_id = $1 AND id = ANY($3)`, from, to, ids); err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `UPDATE bios_passwords SET current_id = $2, current_at = $3, current_taken = $4, pending_id = $5, pending_at = $6
	                       WHERE record_id = $1`, to, n.cur, n.curAt, n.taken, n.pend, n.pendAt)
	return moved, err
}
