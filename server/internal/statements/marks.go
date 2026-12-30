package statements

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// A lost computer's marks (v1.2, requirement 30; decided 2026-12-05, docs/v1.2.md "30 A lost computer"): lost
// (lock or wipe) and found, each one computer's, signed by one of the company's administrators in wmanager-sign. The
// server keeps every one and hands the newest (by its signing time) to the computer at its poll; it can neither mark
// a computer nor end a mark, only withhold or delay one, as any statement.

// ErrOlderMark is a mark not signed after the newest the server holds of that computer: the newest stands.
var ErrOlderMark = errors.New("statements: the computer has a mark signed at that time or later")

// ErrNoComputer is a mark of a computer the company doesn't have.
var ErrNoComputer = errors.New("statements: no such computer in the company")

// ErrMarkAhead is a mark signed later than MarkAhead past the server's time: a clock that is fast would otherwise
// make the marks signed after it, with a right clock, older than it.
var ErrMarkAhead = errors.New("statements: the mark is signed in the future: check the clock of the computer that signed it")

// MarkAhead is how far past the server's time a mark may be signed (the clocks' difference).
const MarkAhead = verify.MarkAhead

// Mark is a computer's mark as the server keeps it.
type Mark struct {
	Seq        int64
	Computer   string
	Type       string // lost or found
	Action     string // lost: lock or wipe
	Message    string
	SignedAt   time.Time
	SignedBy   string // the key's id
	Signer     string // its administrator's name in the admin list the mark names ("" when not known)
	Admins     int64  // that list's sequence
	ReceivedAt time.Time
	Signed     verify.Signed
	// Ended: it no longer checks against the company's admin lists (a list without its key): not handed to the
	// computer; the newest ended, the computer has no mark standing until one is signed again
	Ended bool
}

// SubmitMark takes a lost or found mark signed by one of the company's administrators: checked against the stored
// chain (VerifyMark), of a computer of the company, signed after the newest the server holds of it (an ended one
// too) and not more than MarkAhead past now; kept, its draft done with, written to the audit log (lost.signed,
// found.signed). The computer is cut off while its newest mark is a lost one (computers.lost; an ended one too, as
// only a found ends it); a wipe deletes its recovery keys at once (a locked computer's wipe is that: its TPM no
// longer opens the drive), and the server keeps none of it from then; a found ends its addresses' log.
func SubmitMark(ctx context.Context, s *store.Store, accountID, companyID string, signed verify.Signed, draftID string, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM companies WHERE id = $1 FOR NO KEY UPDATE`, companyID); err != nil {
			return err
		}
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		ch, err := chains.Held(ctx, tx, companyID)
		if err != nil {
			return err
		}
		if ch == nil {
			return ErrNoChain
		}
		m, err := ch.VerifyMark(signed)
		if err != nil {
			return err
		}
		if m.SignedAt.After(now.Add(MarkAhead)) {
			return ErrMarkAhead
		}
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM computers WHERE id = $1 AND company_id = $2`, m.Computer, companyID).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
			return ErrNoComputer
		} else if err != nil {
			return err
		}
		var newest *time.Time
		if err := tx.QueryRow(ctx, `SELECT max(signed_at) FROM computer_marks WHERE computer_id = $1`, m.Computer).Scan(&newest); err != nil {
			return err
		}
		if newest != nil && !m.SignedAt.After(*newest) {
			return ErrOlderMark
		}
		raw, err := json.Marshal(signed)
		if err != nil {
			return err
		}
		var action *string
		if m.Type == verify.TypeLost {
			action = &m.Action
		}
		h := signed.Hash()
		if _, err := tx.Exec(ctx, `INSERT INTO computer_marks (company_id, computer_id, hash, type, action, signed, signed_at, signed_by,
		                             created_by, received_at)
		                           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())`,
			companyID, m.Computer, h[:], m.Type, action, raw, m.SignedAt, signed.Key, accountID); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "23505" {
				if pg.ConstraintName == "computer_marks_newest" { // one at that time already (the check above)
					return ErrOlderMark
				}
				return ErrSame
			}
			return err
		}
		if draftID != "" {
			tag, err := tx.Exec(ctx, `DELETE FROM drafts WHERE id = $1 AND company_id = $2 AND type = $3`, draftID, companyID, m.Type)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrNoDraft
			}
		}
		details := map[string]any{"computer": m.Computer, "hash": hex.EncodeToString(h[:]), "signed_by": signed.Key,
			"administrator": ch.AdminKeys()[signed.Key].Name, "signed_at": m.SignedAt}
		// The computer's row is updated after the keys' sends of it, which lock it (inventory.TakeBitLockerKeys): none
		// is kept after a wipe
		if _, err := tx.Exec(ctx, `UPDATE computers SET lost = $2 WHERE id = $1`, m.Computer, action); err != nil {
			return err
		}
		if m.Type == verify.TypeLost {
			details["action"] = m.Action
		}
		if m.Type == verify.TypeLost && m.Action == verify.MarkWipe {
			tag, err := tx.Exec(ctx, `DELETE FROM bitlocker_keys WHERE computer_id = $1`, m.Computer)
			if err != nil {
				return err
			}
			details["keys_deleted"] = tag.RowsAffected()
		}
		if m.Type == verify.TypeFound {
			if err := computers.EndAddresses(ctx, tx, m.Computer, now); err != nil {
				return err
			}
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, m.Type+".signed", details)
		return err
	})
}

// signerIn is the name an admin list gives a key's administrator.
func signerIn(l *verify.Admins, key string) string {
	for _, ad := range l.Administrators {
		for _, k := range ad.Keys {
			if k.ID == key {
				return ad.Name
			}
		}
	}
	return ""
}

// NewestMark is the computer's newest mark when it was signed after the time given (of the newest the computer
// received; zero: none) and still checks against the company's admin lists, for its poll; nil otherwise. An ended
// one isn't handed (the agent would refuse it at each poll, which would answer at once), nor an older one in its
// place: the computer has no mark standing until one is signed again.
func NewestMark(ctx context.Context, s *store.Store, companyID, computerID string, after time.Time) (*verify.Signed, error) {
	var out *verify.Signed
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT signed FROM computer_marks WHERE company_id = $1 AND computer_id = $2
		                         ORDER BY signed_at DESC LIMIT 1`, companyID, computerID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var signed verify.Signed
		if err := json.Unmarshal(raw, &signed); err != nil {
			return fmt.Errorf("a computer's mark: %w", err)
		}
		ch, err := chains.Held(ctx, tx, companyID)
		if err != nil || ch == nil {
			return err
		}
		if m, err := ch.VerifyMark(signed); err == nil && m.SignedAt.After(after) {
			out = &signed
		}
		return nil
	})
	return out, err
}

// Marks are the company's computers' marks, the newest of each computer first, then the older (computerID set: that
// computer's only), for one of its members (admin: one of its administrators only, as for wmanager-sign).
func Marks(ctx context.Context, s *store.Store, accountID, companyID, computerID string, admin bool) ([]Mark, error) {
	out := []Mark{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, admin); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT seq, computer_id, type, coalesce(action, ''), signed, signed_at, signed_by, received_at
		                            FROM computer_marks WHERE company_id = $1 AND ($2 = '' OR computer_id = $2)
		                            ORDER BY computer_id, signed_at DESC`, companyID, computerID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Mark, error) {
			var m Mark
			var raw []byte
			if err := r.Scan(&m.Seq, &m.Computer, &m.Type, &m.Action, &raw, &m.SignedAt, &m.SignedBy, &m.ReceivedAt); err != nil {
				return m, err
			}
			if err := json.Unmarshal(raw, &m.Signed); err != nil {
				return m, err
			}
			if pm, err := verify.ParseMark(m.Signed.Statement); err == nil { // checked when it was kept
				m.Message, m.Admins = pm.Message, pm.Admins
			}
			return m, nil
		})
		if err != nil || len(out) == 0 {
			return err
		}
		ch, err := chains.Held(ctx, tx, companyID)
		if err != nil {
			return err
		}
		for i := range out {
			_, err := ch.VerifyMark(out[i].Signed)
			out[i].Ended = ch == nil || err != nil
			if ch != nil && out[i].Admins >= 1 && out[i].Admins <= int64(len(ch.Lists)) {
				out[i].Signer = signerIn(ch.Lists[out[i].Admins-1], out[i].SignedBy)
			}
		}
		return nil
	})
	return out, err
}

// The steps an agent reports of its acting on its computer's mark (v1.2, requirement 30): shutdown (Windows Home, or
// no BitLocker: it shuts down at each start), locking (its keys done: BitLocker's recovery comes), locked (recovery
// forced: the computer restarts), relocked (at a start, the recovery key typed without a found), found (its TPM back),
// wiping (Windows' reset starts), wipefallback (the reset couldn't start: its drive locked with a key never sent),
// failed (a step failed: the detail says which; tried again).
var MarkSteps = []string{"shutdown", "locking", "locked", "relocked", "found", "wiping", "wipefallback", "failed"}

// MaxMarkDetail is the longest detail of a step kept; MarkStepAgain how long the same step of the same mark adds no
// audit entry.
const (
	MaxMarkDetail = 1000
	MarkStepAgain = time.Hour
)

// ErrMarkStep is a step report the server doesn't take: an unknown step, or a mark not the computer's.
var ErrMarkStep = errors.New("statements: not a step of one of the computer's marks")

// MaxMarkStepsHour is how many of a computer's step reports a server writes to the audit log in an hour
// (MarkStepLimit): far more than an agent tells (a few at each start of a lost computer), so that a computer taken
// over can't fill its company's audit log, which nothing cleans for two years at least, nor flood its receivers.
const MaxMarkStepsHour = 16

// MarkStepLimit counts each computer's step reports written to the audit log, for an hour from the first, in this
// server's memory (as the sign-in's limits are; each server counts its own). Its zero value is ready.
type MarkStepLimit struct {
	mu    sync.Mutex
	of    map[string]markWindow // by computer
	swept time.Time
}

type markWindow struct {
	start time.Time
	n     int
}

// take takes one of the computer's places of the hour: false when none is left. The windows past are forgotten once a
// minute.
func (l *MarkStepLimit) take(computerID string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	past := func(w markWindow) bool { return now.Sub(w.start) >= time.Hour || now.Before(w.start) }
	if now.Sub(l.swept) >= time.Minute || now.Before(l.swept) {
		maps.DeleteFunc(l.of, func(_ string, w markWindow) bool { return past(w) })
		l.swept = now
	}
	w := l.of[computerID]
	if past(w) {
		w = markWindow{start: now}
	}
	if w.n >= MaxMarkStepsHour {
		return false
	}
	w.n++
	if l.of == nil {
		l.of = map[string]markWindow{}
	}
	l.of[computerID] = w
	return true
}

// Report is ReportMarkStep within the limit: a report that would add an audit entry past the computer's
// MaxMarkStepsHour adds none (nor an event of the company's), but is kept as the computer's last step, shown in the
// panel, as the same step again within MarkStepAgain is.
func (l *MarkStepLimit) Report(ctx context.Context, s *store.Store, companyID, computerID string, mark [32]byte, step, detail string,
	now time.Time) error {
	return reportMarkStep(ctx, s, companyID, computerID, mark, step, detail, now, func() bool { return l.take(computerID, now) })
}

// ReportMarkStep keeps what a computer reports of its acting on one of its marks (its statement's hash), the newest
// over the one before, and writes it to the company's audit log (lost.step), its detail cut to MaxMarkDetail. Without
// a limit (MarkStepLimit.Report has one, the agent API's).
func ReportMarkStep(ctx context.Context, s *store.Store, companyID, computerID string, mark [32]byte, step, detail string, now time.Time) error {
	return reportMarkStep(ctx, s, companyID, computerID, mark, step, detail, now, nil)
}

// reportMarkStep is ReportMarkStep, asking mayLog (nil: yes) before a report that adds an audit entry is kept.
func reportMarkStep(ctx context.Context, s *store.Store, companyID, computerID string, mark [32]byte, step, detail string, now time.Time,
	mayLog func() bool) error {
	if !slices.Contains(MarkSteps, step) {
		return ErrMarkStep
	}
	detail = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(detail, "?"))
	if r := []rune(detail); len(r) > MaxMarkDetail {
		detail = string(r[:MaxMarkDetail])
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM computer_marks WHERE company_id = $1 AND computer_id = $2 AND hash = $3`,
			companyID, computerID, mark[:]).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMarkStep
		}
		if err != nil {
			return err
		}
		// The computer's row locked: its reports one at a time. The same step of the same mark within MarkStepAgain
		// of one logged changes the row only: a computer shut down at each start, or a key taken from one, doesn't
		// fill the audit log
		var lastStep *string
		var lastMark []byte
		var lastAt *time.Time
		var lastLogged bool
		if err := tx.QueryRow(ctx, `SELECT mark_step, mark_step_mark, mark_step_at, mark_step_logged FROM computers
		                            WHERE id = $1 FOR NO KEY UPDATE`, computerID).Scan(&lastStep, &lastMark, &lastAt, &lastLogged); err != nil {
			return err
		}
		again := lastStep != nil && *lastStep == step && bytes.Equal(lastMark, mark[:]) && lastLogged && lastAt != nil &&
			now.Sub(*lastAt) < MarkStepAgain
		// Another step, or another mark's, is an entry, within the limit (steps taken in turn would add one each);
		// past it the row only, so that the panel shows the newest, marked not logged: its repeat is logged once the
		// limit allows. (The receivers' event, the trigger wm_event_computer's, goes by the same: migration 79.)
		logged := !again && (mayLog == nil || mayLog())
		if _, err := tx.Exec(ctx, `UPDATE computers SET mark_step = $2, mark_step_mark = $3, mark_step_at = $4, mark_step_detail = $5,
		                           mark_step_logged = $6 WHERE id = $1`, computerID, step, mark[:], now, detail, again || logged); err != nil {
			return err
		}
		if !logged {
			return nil
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "computer:"+computerID, "lost.step",
			map[string]any{"computer": computerID, "mark": hex.EncodeToString(mark[:]), "step": step, "detail": detail})
		return err
	})
}

// MarkStep is a computer's last step report: of which mark (its hash, hex), what, when, and its detail.
type MarkStep struct {
	Mark, Step, Detail string
	At                 time.Time
}

// LastMarkStep is the computer's last step report (nil: none), for one of the company's members.
func LastMarkStep(ctx context.Context, s *store.Store, accountID, companyID, computerID string) (*MarkStep, error) {
	var out *MarkStep
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		var step *string
		var mark []byte
		var at *time.Time
		var detail string
		err := tx.QueryRow(ctx, `SELECT mark_step, mark_step_mark, mark_step_at, mark_step_detail FROM computers
		                         WHERE id = $1 AND company_id = $2`, computerID, companyID).Scan(&step, &mark, &at, &detail)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (step == nil || at == nil) {
			return nil
		}
		if err != nil {
			return err
		}
		out = &MarkStep{Mark: hex.EncodeToString(mark), Step: *step, Detail: detail, At: *at}
		return nil
	})
	return out, err
}
