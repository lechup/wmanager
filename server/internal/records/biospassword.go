package records

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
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
// The item's problem (part 33c-4), when said, is kept, since when it was first said (none: cleared; a password the
// BIOS took clears it too).
func TakeBIOSPassword(ctx context.Context, s *store.Store, companyID, computerID string, in agentproto.BIOSPasswordSend,
	now time.Time) (agentproto.BIOSPasswordAnswer, error) {
	var out agentproto.BIOSPasswordAnswer
	if in.Current != nil && (!in.Current.Valid() || in.Current.Taken.IsZero()) || in.Pending != nil && !in.Pending.Valid() ||
		in.Current != nil && in.Pending != nil && in.Current.ID == in.Pending.ID ||
		in.Problem != nil && !agentproto.ValidBIOSPasswordProblem(*in.Problem) {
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
		var pendingBy string
		if err := tx.QueryRow(ctx, `SELECT current_id, current_taken, pending_id, pending_by FROM bios_passwords WHERE record_id = $1 FOR UPDATE`,
			record).Scan(&out.Current, &held, &out.Pending, &pendingBy); err != nil {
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
				} else {
					if out.Current != "" {
						details["replaced"] = out.Current // an older one: the server's restored
					}
					if out.Pending != "" && pendingBy != "" && pendingBy != computerID {
						// Another computer's (a computer enrolled again): older than the one its BIOS took
						details["dropped"], out.Pending = out.Pending, ""
					}
				}
				out.Current = c.ID
				// Which computer gave it: the pending one's, the one it was; else this one
				if _, err := tx.Exec(ctx, `UPDATE bios_passwords SET current_id = $2, current_at = $3, current_taken = $4, pending_id = $5,
				                                  pending_at = CASE WHEN $5 = '' THEN NULL ELSE pending_at END,
				                                  current_by = CASE WHEN pending_id = $2 THEN pending_by ELSE $6 END,
				                                  pending_by = CASE WHEN $5 = '' THEN '' ELSE pending_by END,
				                                  problem = '', problem_at = NULL
				                           WHERE record_id = $1`, record, out.Current, now, taken, out.Pending, computerID); err != nil {
					return err
				}
				if err := note("bios_password.set", details); err != nil {
					return err
				}
			case lost == "": // the BIOS took the server's after it: the agent's disk restored
				give = "older"
			}
		}
		sent := in.Pending // asking, the one the agent holds: given back, nothing given away
		if give != "" && (out.Current != "" || out.Pending != "") || lost != "" {
			in.Pending = nil // the server's taken first; none from a computer marked lost
		}
		if p := in.Pending; p != nil {
			if err := keep(p); err != nil {
				return err
			}
			if p.ID != out.Pending && p.ID != out.Current { // the current one: an agent that didn't learn it was taken
				out.Pending = p.ID
				if _, err := tx.Exec(ctx, `UPDATE bios_passwords SET pending_id = $2, pending_at = $3, pending_by = $4 WHERE record_id = $1`,
					record, out.Pending, now, computerID); err != nil {
					return err
				}
				if err := note("bios_password.sent", map[string]any{"id": p.ID}); err != nil {
					return err
				}
			}
		}
		if in.Problem != nil && lost == "" {
			if _, err := tx.Exec(ctx, `UPDATE bios_passwords SET problem = $2,
			                                  problem_at = CASE WHEN $2 = '' THEN NULL WHEN problem = $2 THEN problem_at ELSE $3 END
			                           WHERE record_id = $1`, record, *in.Problem, now); err != nil {
				return err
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
		// Each with whether another computer gave it (a computer enrolled again: its record's, changed by the item), or
		// this one
		rows, err := tx.Query(ctx, `SELECT v.id, v.password, CASE WHEN v.id = b.current_id THEN b.current_taken END,
		                                   (CASE WHEN v.id = b.current_id THEN b.current_by ELSE b.pending_by END) NOT IN ('', $2),
		                                   (CASE WHEN v.id = b.current_id THEN b.current_by ELSE b.pending_by END) = $2
		                            FROM bios_password_values v JOIN bios_passwords b ON b.record_id = v.record_id
		                            WHERE v.record_id = $1`, record, computerID)
		if err != nil {
			return err
		}
		type givenOne struct {
			p          agentproto.BIOSPassword
			other, own bool
		}
		given, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (givenOne, error) {
			var g givenOne
			var taken *time.Time
			err := row.Scan(&g.p.ID, &g.p.Password, &taken, &g.other, &g.own)
			if taken != nil {
				g.p.Taken = taken.UTC()
			}
			return g, err
		})
		if err != nil {
			return err
		}
		details, holds := map[string]any{"why": give}, false
		for _, g := range given {
			if g.p.ID == out.Current {
				out.Given, out.GivenOther, details["id"] = &g.p, g.other, g.p.ID
			} else if g.p.ID == out.Pending {
				out.GivenPending, out.GivenPendingOther, details["pending"] = &g.p, g.other, g.p.ID
				holds = g.own || sent != nil && sent.ID == g.p.ID && sent.Password == g.p.Password
			}
		}
		if out.Given == nil && holds {
			// Only a pending one given back that the agent made or holds already (it asks at each of the item's
			// runs): none given away
			return nil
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
// pending one), else to's, with its pending one (whose outcome isn't known: maybe the BIOS's), from's when it has none;
// each with the computer that gave it (to's another's: the item changes it). Why the item can't set one goes with
// from's computer (to's, said by another, dropped). What moved, for the audit (nil: none).
func moveBIOSPasswords(ctx context.Context, tx pgx.Tx, companyID, from, to string) (map[string]any, error) {
	type state struct {
		cur, pend, curBy, pendBy string
		curAt, taken, pendAt     *time.Time
	}
	read := func(record string) (state, error) {
		var st state
		err := tx.QueryRow(ctx, `SELECT current_id, current_at, current_taken, pending_id, pending_at, current_by, pending_by
		                         FROM bios_passwords WHERE record_id = $1 FOR UPDATE`, record).
			Scan(&st.cur, &st.curAt, &st.taken, &st.pend, &st.pendAt, &st.curBy, &st.pendBy)
		if errors.Is(err, pgx.ErrNoRows) {
			return st, nil
		}
		return st, err
	}
	// Both rows locked in their records' order, as the closing's export locks them
	if _, err := tx.Exec(ctx, `SELECT 1 FROM bios_passwords WHERE record_id IN ($1, $2) ORDER BY record_id FOR UPDATE`, from, to); err != nil {
		return nil, err
	}
	// Why the item can't set one, as the computer's agent said last, goes with it; none said, none kept (part 33c-4)
	if _, err := tx.Exec(ctx, `UPDATE bios_passwords SET problem = '', problem_at = NULL WHERE record_id = $1`, to); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO bios_passwords (record_id, company_id, problem, problem_at)
	                           SELECT $2, company_id, problem, problem_at FROM bios_passwords WHERE record_id = $1 AND problem <> ''
	                           ON CONFLICT (record_id) DO UPDATE SET problem = EXCLUDED.problem, problem_at = EXCLUDED.problem_at`,
		from, to); err != nil {
		return nil, err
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
		n.pend, n.pendAt, n.pendBy = f.pend, f.pendAt, f.pendBy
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
	_, err = tx.Exec(ctx, `UPDATE bios_passwords SET current_id = $2, current_at = $3, current_taken = $4, pending_id = $5, pending_at = $6,
	                              current_by = $7, pending_by = $8
	                       WHERE record_id = $1`, to, n.cur, n.curAt, n.taken, n.pend, n.pendAt, n.curBy, n.pendBy)
	return moved, err
}

// BIOSPasswordState is what a record holds of its BIOS password, as the panel shows it (ids and times, never a
// password; v1.4, part 33c-3): the current one (when the server learnt it, when the BIOS took it by the computer's
// clock) and the pending one, each with when it was last shown (zero: never; one shown is to be changed, 33c-4); why
// the library's item can't set one (agentproto.BIOSPasswordProblems, "" none), since when (part 33c-4).
type BIOSPasswordState struct {
	RecordID     string
	CurrentID    string
	CurrentAt    time.Time
	CurrentTaken time.Time
	CurrentShown time.Time
	PendingID    string
	PendingAt    time.Time
	PendingShown time.Time
	Problem      string
	ProblemAt    time.Time
}

// Held says whether the record holds one.
func (b BIOSPasswordState) Held() bool { return b.CurrentID != "" || b.PendingID != "" }

// ErrNoBIOSPassword is a record that holds no BIOS password.
var ErrNoBIOSPassword = errors.New("records: no BIOS password held")

// biosStateQuery reads a record's state, by its id ($2) or its computer's ($3).
const biosStateQuery = `
	SELECT b.record_id, r.computer_id, b.current_id, b.current_at, b.current_taken, cs.shown_at, b.pending_id, b.pending_at, ps.shown_at,
	       b.problem, b.problem_at
	FROM bios_passwords b JOIN records r ON r.id = b.record_id
	LEFT JOIN bios_password_shown cs ON cs.record_id = b.record_id AND cs.id = b.current_id
	LEFT JOIN bios_password_shown ps ON ps.record_id = b.record_id AND ps.id = b.pending_id
	WHERE b.company_id = $1 AND ($2 <> '' AND b.record_id::text = $2 OR $3 <> '' AND r.computer_id = $3)`

// scanBIOSState scans a row of biosStateQuery.
func scanBIOSState(row pgx.Row) (BIOSPasswordState, *string, error) {
	var b BIOSPasswordState
	var computer *string
	var at, taken, shown, pendingAt, pendingShown, problemAt *time.Time
	err := row.Scan(&b.RecordID, &computer, &b.CurrentID, &at, &taken, &shown, &b.PendingID, &pendingAt, &pendingShown, &b.Problem,
		&problemAt)
	for _, t := range []struct {
		to   *time.Time
		from *time.Time
	}{{&b.CurrentAt, at}, {&b.CurrentTaken, taken}, {&b.CurrentShown, shown}, {&b.PendingAt, pendingAt}, {&b.PendingShown, pendingShown},
		{&b.ProblemAt, problemAt}} {
		if t.from != nil {
			*t.to = *t.from
		}
	}
	if computer == nil { // the item's, of a computer no longer there
		b.Problem, b.ProblemAt = "", time.Time{}
	}
	return b, computer, err
}

// BIOSPasswordOf is the state of a record's BIOS password, by the record's id or its computer's, as one of the
// company's members sees it (the page's own rights checked before: the computer's, the record's); none held, zero.
func BIOSPasswordOf(ctx context.Context, s *store.Store, accountID, companyID, recordID, computerID string) (BIOSPasswordState, error) {
	var b BIOSPasswordState
	if recordID != "" && !isUUID(recordID) || recordID == "" && computerID == "" {
		return b, nil
	}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		var err error
		b, _, err = scanBIOSState(tx.QueryRow(ctx, biosStateQuery, companyID, recordID, computerID))
		if errors.Is(err, pgx.ErrNoRows) {
			b, err = BIOSPasswordState{}, nil
		}
		return err
	})
	return b, err
}

// ShowBIOSPassword gives one of the company's administrators a record's BIOS passwords, by the record's id or its
// computer's: the current one and the pending one (its outcome not known: maybe the BIOS's), the showing written to
// the company's audit log in the same transaction, before they go out, and marked on each (shown: to be changed).
func ShowBIOSPassword(ctx context.Context, s *store.Store, accountID, companyID, recordID, computerID string, now time.Time) (
	BIOSPasswordState, map[string]string, error) {
	var b BIOSPasswordState
	values := map[string]string{}
	if recordID != "" && !isUUID(recordID) || recordID == "" && computerID == "" {
		return b, nil, ErrNoBIOSPassword
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		switch role, err := chains.Role(ctx, tx, accountID, companyID); {
		case err != nil:
			return err
		case role == "":
			return chains.ErrNotMember
		case role != "admin":
			return chains.ErrNotAdmin
		}
		// Its passwords' row locked: what is shown is what is marked (an agent's sending, its record locked first,
		// waits for it)
		var record string
		err := tx.QueryRow(ctx, `SELECT b.record_id FROM bios_passwords b JOIN records r ON r.id = b.record_id
		                         WHERE b.company_id = $1 AND ($2 <> '' AND b.record_id::text = $2 OR $3 <> '' AND r.computer_id = $3)
		                         FOR UPDATE OF b`, companyID, recordID, computerID).Scan(&record)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoBIOSPassword
		} else if err != nil {
			return err
		}
		var computer *string
		b, computer, err = scanBIOSState(tx.QueryRow(ctx, biosStateQuery, companyID, record, ""))
		if err != nil {
			return err
		}
		if !b.Held() {
			return ErrNoBIOSPassword
		}
		rows, err := tx.Query(ctx, `SELECT id, password FROM bios_password_values WHERE record_id = $1 AND id IN ($2, $3)`,
			record, b.CurrentID, b.PendingID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, password string
			if err := rows.Scan(&id, &password); err != nil {
				return err
			}
			values[id] = password
		}
		if err := rows.Err(); err != nil {
			return err
		}
		details := map[string]any{"record": record, "current": b.CurrentID, "pending": b.PendingID}
		if computer != nil {
			details["computer"] = *computer
		}
		if err := markBIOSShown(ctx, tx, companyID, record, []string{b.CurrentID, b.PendingID}, now); err != nil {
			return err
		}
		if b.CurrentID != "" {
			b.CurrentShown = now
		}
		if b.PendingID != "" {
			b.PendingShown = now
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "bios_password.shown", details)
		return err
	})
	if err != nil {
		return BIOSPasswordState{}, nil, err
	}
	return b, values, nil
}

// markBIOSShown marks the record's passwords of the ids shown at now ("" none).
func markBIOSShown(ctx context.Context, tx pgx.Tx, companyID, record string, ids []string, now time.Time) error {
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO bios_password_shown (record_id, id, company_id, shown_at) VALUES ($1, $2, $3, $4)
		                           ON CONFLICT (record_id, id) DO UPDATE SET shown_at = excluded.shown_at`, record, id, companyID, now); err != nil {
			return err
		}
	}
	return nil
}

// ExportedBIOSPassword is a BIOS password in a company's export: its equipment's record (serial number, model, its
// computer when enrolled), which one (current or pending: its outcome not known, maybe the BIOS's), and since when
// (the current one: when the BIOS took it, by the computer's clock; the pending one: when the server got it).
type ExportedBIOSPassword struct {
	RecordID, Serial, Model, ComputerID, ComputerName string
	Which, ID, Password                               string
	Since                                             time.Time
}

// ExportBIOSPasswords gives one of the company's administrators every BIOS password the server holds of its
// equipment, once its removal is announced (as ExportBitLockerKeys): each counts as shown (marked, and an entry
// bios_password.shown with export in the company's audit log), in the same transaction, before they go out. By serial
// number.
func ExportBIOSPasswords(ctx context.Context, s *store.Store, accountID, companyID string, now time.Time) ([]ExportedBIOSPassword, error) {
	var out []ExportedBIOSPassword
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		out, err = ExportBIOSPasswordsTx(ctx, tx, accountID, companyID, now)
		return err
	})
	return out, err
}

// ExportBIOSPasswordsTx is ExportBIOSPasswords in a transaction of the server's own work (the closing's export, with
// the recovery keys). The passwords' rows are locked in their records' order, as moveBIOSPasswords locks them; one an
// agent's sending changes at that very moment (its record locked first) waits, or PostgreSQL ends one side of a
// deadlock: the export is asked again.
func ExportBIOSPasswordsTx(ctx context.Context, tx pgx.Tx, accountID, companyID string, now time.Time) ([]ExportedBIOSPassword, error) {
	var out []ExportedBIOSPassword
	err := func() error {
		switch role, err := chains.Role(ctx, tx, accountID, companyID); {
		case err != nil:
			return err
		case role == "":
			return chains.ErrNotMember
		case role != "admin":
			return chains.ErrNotAdmin
		}
		if err := accounts.Announced(ctx, tx, companyID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM bios_passwords WHERE company_id = $1 ORDER BY record_id FOR NO KEY UPDATE`,
			companyID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT b.record_id, r.serial, r.model, coalesce(r.computer_id, ''), coalesce(c.name, ''),
			       CASE WHEN v.id = b.current_id THEN 'current' ELSE 'pending' END, v.id, v.password,
			       CASE WHEN v.id = b.current_id THEN b.current_taken ELSE b.pending_at END
			FROM bios_passwords b JOIN records r ON r.id = b.record_id LEFT JOIN computers c ON c.id = r.computer_id
			JOIN bios_password_values v ON v.record_id = b.record_id AND v.id IN (b.current_id, b.pending_id)
			WHERE b.company_id = $1`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ExportedBIOSPassword, error) {
			var e ExportedBIOSPassword
			err := r.Scan(&e.RecordID, &e.Serial, &e.Model, &e.ComputerID, &e.ComputerName, &e.Which, &e.ID, &e.Password, &e.Since)
			return e, err
		})
		if err != nil {
			return err
		}
		slices.SortFunc(out, func(a, b ExportedBIOSPassword) int {
			return cmp.Or(cmp.Compare(a.Serial, b.Serial), cmp.Compare(a.RecordID, b.RecordID), cmp.Compare(a.Which, b.Which))
		})
		shown := map[string][]string{} // by record
		var order []string
		for _, e := range out {
			if shown[e.RecordID] == nil {
				order = append(order, e.RecordID)
			}
			shown[e.RecordID] = append(shown[e.RecordID], e.ID)
		}
		for _, record := range order {
			if err := markBIOSShown(ctx, tx, companyID, record, shown[record], now); err != nil {
				return err
			}
			details := map[string]any{"record": record, "ids": shown[record], "export": true}
			if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "bios_password.shown",
				details); err != nil {
				return err
			}
		}
		return nil
	}()
	return out, err
}

// BIOSPasswordsHeld is how many of the company's records hold a BIOS password, as one of its members sees it (the
// export's page).
func BIOSPasswordsHeld(ctx context.Context, s *store.Store, accountID, companyID string) (int, error) {
	var n int
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM bios_passwords WHERE company_id = $1 AND (current_id <> '' OR pending_id <> '')`,
			companyID).Scan(&n)
	})
	return n, err
}
