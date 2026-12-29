// Package audit is the audit log (requirement 25): who did what and when, in chains that can't be changed
// unnoticed. Each entry holds the hash of the one before; the newest hash, the head, is written down off the
// server (docs/architecture.md, "The server inside"), so the history up to a head seen there can be checked. A chain
// may lose its oldest entries past its period (v1.3, requirement 26b): it is checked from then on from its anchor,
// the last entry cut (Cut, Judge).
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/notices"
	"github.com/lechup/wmanager/server/internal/store"
)

// ServerChain is the chain of the server's own events: accounts, companies, and every account's sign-ins
// (an account may belong to several companies).
const ServerChain = "server"

// CompanyChain is the chain of one company.
func CompanyChain(companyID string) string { return "company:" + companyID }

// Entry is one event, as it is hashed.
type Entry struct {
	Seq     int64          `json:"seq"`
	At      time.Time      `json:"at"`
	Chain   string         `json:"chain"`
	Actor   string         `json:"actor"` // "account:<id>", "system"
	Action  string         `json:"action"`
	Details map[string]any `json:"details,omitzero"`
}

// Head is the newest entry of a chain.
type Head struct {
	Chain string
	Seq   int64
	Hash  [32]byte
}

func (h Head) String() string { return fmt.Sprintf("%s #%d %x", h.Chain, h.Seq, h.Hash) }

// Noticed are the actions of a company's chain e-mailed to all its administrators as well (v1.3, requirement 20a;
// docs/v1.3.md "20 SSO for the panel"): what would outlast a provider taken over and fixed, or lock the real
// administrators out (others for what they change only: AppendNoticed). Against a provider that also holds the
// company's mail, the e-mails can be deleted before they are read; the entry itself goes to the company's receivers.
var Noticed = map[string]bool{
	"enrollment-token.made": true, "installer.made": true,
	"loki.set": true, "loki.cleared": true,
	"receiver.add": true, "receiver.remove": true, "receiver.cert": true, "receiver.headers": true,
	"token.make": true, "token.remove": true,
	"alerts.webhook.add": true, "alerts.webhook.remove": true,
	"sso.connection.set": true, "sso.connection.remove": true, "sso.owner.mapping": true,
	"sso.domain.ask": true, "sso.domain.approve": true, "sso.domain.refuse": true, "sso.domain.remove": true,
	"member.set": true, "member.rights": true,
	"passkey.vouch": true, "passkey.withdraw": true,
	"account.sessions.end": true,
}

// Append adds an entry to a chain, in the transaction of the change it records, so both are kept or neither. The
// transaction must be the server's own (store.System).
func Append(ctx context.Context, tx pgx.Tx, chain, companyID, actor, action string, details map[string]any) (Head, error) {
	notice := ""
	if Noticed[action] {
		notice = "change"
	}
	return AppendNoticed(ctx, tx, chain, companyID, actor, action, details, notice)
}

// AppendNoticed is Append, a company's entry e-mailed to all its administrators as a notice of the kind given
// (notice.<kind>.subject and .body, with the company's name, the action and who made it), whatever its action: for a
// change e-mailed only for what it changes, which its action alone doesn't say (the alerts' e-mail addresses, the
// monthly compliance report turned on; decided 2026-12-29). "" e-mails none.
func AppendNoticed(ctx context.Context, tx pgx.Tx, chain, companyID, actor, action string, details map[string]any, notice string) (Head, error) {
	if (chain == ServerChain) != (companyID == "") || (companyID != "" && chain != CompanyChain(companyID)) {
		return Head{}, fmt.Errorf("audit: chain %q doesn't fit company %q", chain, companyID)
	}
	// The head row is locked until the transaction ends, so two entries never take the same place.
	if _, err := tx.Exec(ctx, `INSERT INTO audit_heads (chain, seq, hash) VALUES ($1, 0, $2)
	                           ON CONFLICT (chain) DO NOTHING`, chain, make([]byte, 32)); err != nil {
		return Head{}, fmt.Errorf("audit: %w", err)
	}
	var seq int64
	var prev []byte
	if err := tx.QueryRow(ctx, `SELECT seq, hash FROM audit_heads WHERE chain = $1 FOR UPDATE`, chain).
		Scan(&seq, &prev); err != nil {
		return Head{}, fmt.Errorf("audit: %w", err)
	}
	e := Entry{Seq: seq + 1, At: time.Now().UTC().Truncate(time.Microsecond), Chain: chain, Actor: actor,
		Action: action, Details: details}
	raw, err := json.Marshal(e, json.Deterministic(true))
	if err != nil {
		return Head{}, fmt.Errorf("audit: %w", err)
	}
	h := link(prev, raw)
	var company any
	if companyID != "" {
		company = companyID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_log (chain, seq, company_id, entry, hash) VALUES ($1, $2, $3, $4, $5)`,
		chain, e.Seq, company, raw, h[:]); err != nil {
		return Head{}, fmt.Errorf("audit: %w", err)
	}
	if companyID != "" && notice != "" {
		by := actor
		if id, ok := strings.CutPrefix(actor, "account:"); ok {
			if err := tx.QueryRow(ctx, `SELECT email FROM accounts WHERE id::text = $1`, id).Scan(&by); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return Head{}, fmt.Errorf("audit: %w", err)
			}
		}
		if err := notices.Add(ctx, tx, companyID, notice, map[string]string{"action": action, "by": by}, e.At); err != nil {
			return Head{}, fmt.Errorf("audit: the notice: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE audit_heads SET seq = $2, hash = $3 WHERE chain = $1`, chain, e.Seq, h[:]); err != nil {
		return Head{}, fmt.Errorf("audit: %w", err)
	}
	return Head{Chain: chain, Seq: e.Seq, Hash: h}, nil
}

func link(prev, entry []byte) [32]byte {
	d := sha256.New()
	d.Write(prev)
	d.Write(entry)
	var h [32]byte
	d.Sum(h[:0])
	return h
}

// ErrBroken means the stored chain doesn't hash to what it says, or doesn't lead to a head seen elsewhere.
var ErrBroken = errors.New("audit: the chain is broken")

// Record is an entry as stored, with its hash.
type Record struct {
	Entry Entry
	Raw   []byte
	Hash  [32]byte
}

// Anchor is the last entry cut off a chain's start (v1.3, requirement 26b): its number and hash, which the entry after
// it links to, when it was cut (by the database's clock), and the period in days the server cut by.
type Anchor struct {
	Seq  int64
	Hash [32]byte
	At   time.Time
	Keep int
}

func (a *Anchor) String() string { return fmt.Sprintf("#%d %x", a.Seq, a.Hash) }

// Read returns a chain's entries in order, checking each link, from its anchor (nil when it was never cut). who
// decides, through row-level security, which chains can be read.
func Read(ctx context.Context, s *store.Store, who store.Who, chain string) ([]Record, *Anchor, error) {
	var out []Record
	var a *Anchor
	err := s.TxWith(ctx, snapshot, who, func(tx pgx.Tx) error {
		var err error
		if a, err = anchorOf(ctx, tx, chain); err != nil {
			return err
		}
		out, err = readTx(ctx, tx, chain, a, -1, true)
		return err
	})
	return out, a, err
}

// snapshot reads a chain and its anchor as one, should a cut be made meanwhile.
var snapshot = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}

// ReadUnchecked returns a chain's entries as stored, with their stored hashes, without checking the links: for
// the export of a chain that may be broken, which is when someone needs it most. With them, its anchor (nil when it
// was never cut).
func ReadUnchecked(ctx context.Context, s *store.Store, who store.Who, chain string) ([]Record, *Anchor, error) {
	var out []Record
	var a *Anchor
	err := s.TxWith(ctx, snapshot, who, func(tx pgx.Tx) error {
		var err error
		if a, err = anchorOf(ctx, tx, chain); err != nil {
			return err
		}
		out, err = readTx(ctx, tx, chain, a, -1, false)
		return err
	})
	return out, a, err
}

// EachUnchecked reads a chain as ReadUnchecked does, but n entries at a time, each page in a transaction of its own
// and given out after it, so that none of the chain is held, nor a transaction while the entries are written: first
// the chain's anchor (nil when it was never cut) to anchor, then each entry, in order, to entry. The anchor, the
// newest entry and the first page are read in one snapshot, and the entries up to that newest one only: the chain
// only grows, so they are what ReadUnchecked would have read then, byte for byte. A cut that takes entries not read
// yet, or entries gone otherwise, ends it with ErrChangedWhileRead; an error either function returns, with it.
func EachUnchecked(ctx context.Context, s *store.Store, who store.Who, chain string, n int, anchor func(*Anchor) error,
	entry func(Record) error) error {
	n = max(n, 1)
	var a *Anchor
	var head, after int64 // the newest entry who may read (0: none), the last one given
	var page []Record
	var last int64
	err := s.TxWith(ctx, snapshot, who, func(tx pgx.Tx) error {
		var err error
		if a, err = anchorOf(ctx, tx, chain); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(seq), 0) FROM audit_log WHERE chain = $1`, chain).Scan(&head); err != nil {
			return err
		}
		page, last, err = uncheckedPage(ctx, tx, chain, 0, head, n)
		return err
	})
	if err != nil {
		return err
	}
	if err := anchor(a); err != nil {
		return err
	}
	for {
		for _, r := range page {
			if err := entry(r); err != nil {
				return err
			}
		}
		if len(page) > 0 {
			after = last
		}
		if after >= head {
			return nil
		}
		if len(page) < n { // the rest up to head, there when it began, is gone
			return fmt.Errorf("%w: entries %d to %d", ErrChangedWhileRead, after+1, head)
		}
		if err := s.TxWith(ctx, snapshot, who, func(tx pgx.Tx) error {
			now, err := anchorOf(ctx, tx, chain)
			if err != nil {
				return err
			}
			if now != nil && now.Seq > after {
				return fmt.Errorf("%w: cut up to entry %d", ErrChangedWhileRead, now.Seq)
			}
			page, last, err = uncheckedPage(ctx, tx, chain, after, head, n)
			return err
		}); err != nil {
			return err
		}
	}
}

// ErrChangedWhileRead means entries of a chain read a page at a time (EachUnchecked) went before they were read.
var ErrChangedWhileRead = errors.New("audit: the chain changed while it was read")

// uncheckedPage reads at most n entries of a chain after entry after, up to entry upTo, as stored (ReadUnchecked),
// with the number of the last.
func uncheckedPage(ctx context.Context, tx pgx.Tx, chain string, after, upTo int64, n int) ([]Record, int64, error) {
	rows, err := tx.Query(ctx, `SELECT seq, entry, hash FROM audit_log WHERE chain = $1 AND seq > $2 AND seq <= $3
	                            ORDER BY seq LIMIT $4`, chain, after, upTo, n)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Record
	var last int64
	for rows.Next() {
		var raw, stored []byte
		if err := rows.Scan(&last, &raw, &stored); err != nil {
			return nil, 0, err
		}
		r := Record{Raw: raw}
		json.Unmarshal(raw, &r.Entry) // best effort, as ReadUnchecked: the raw entry and its stored hash are what count
		copy(r.Hash[:], stored)
		out = append(out, r)
	}
	return out, last, rows.Err()
}

// AnchorOf reads a chain's anchor in the transaction (nil: never cut).
func AnchorOf(ctx context.Context, tx pgx.Tx, chain string) (*Anchor, error) {
	return anchorOf(ctx, tx, chain)
}

// anchorOf reads a chain's anchor (nil: never cut).
func anchorOf(ctx context.Context, tx pgx.Tx, chain string) (*Anchor, error) {
	var a Anchor
	var hash []byte
	err := tx.QueryRow(ctx, `SELECT seq, hash, cut_at, keep_days FROM audit_anchors WHERE chain = $1`, chain).
		Scan(&a.Seq, &hash, &a.At, &a.Keep)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	copy(a.Hash[:], hash)
	return &a, nil
}

// readTx reads a chain up to entry upTo (all of it when upTo < 0), checking each link when check is set: from the
// anchor a, or from the chain's start when a is nil.
func readTx(ctx context.Context, tx pgx.Tx, chain string, a *Anchor, upTo int64, check bool) ([]Record, error) {
	rows, err := tx.Query(ctx, `SELECT seq, entry, hash FROM audit_log WHERE chain = $1 AND ($2 < 0 OR seq <= $2)
	                            ORDER BY seq`, chain, upTo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	prev, first := make([]byte, 32), int64(1)
	if a != nil {
		prev, first = a.Hash[:], a.Seq+1
	}
	for rows.Next() {
		var seq int64
		var raw, stored []byte
		if err := rows.Scan(&seq, &raw, &stored); err != nil {
			return nil, err
		}
		var e Entry
		if !check {
			json.Unmarshal(raw, &e) // best effort: the raw entry and its stored hash are what count
			var h [32]byte
			copy(h[:], stored)
			out = append(out, Record{Entry: e, Raw: raw, Hash: h})
			continue
		}
		if err := json.Unmarshal(raw, &e, json.RejectUnknownMembers(true)); err != nil {
			return nil, fmt.Errorf("%w: entry %d: %v", ErrBroken, seq, err)
		}
		h := link(prev, raw)
		want := first + int64(len(out))
		if e.Seq != seq || seq != want || e.Chain != chain || !bytes.Equal(h[:], stored) {
			return nil, fmt.Errorf("%w at entry %d", ErrBroken, want)
		}
		out = append(out, Record{Entry: e, Raw: raw, Hash: h})
		prev = h[:]
	}
	return out, rows.Err()
}

// ErrNoChain means there is no such chain, or none who may read.
var ErrNoChain = errors.New("audit: no such chain")

// Verify checks a whole chain, from its anchor when it was cut: each link, that it ends at the head the server keeps
// for it, and, when a head seen elsewhere is given (e.g. the one wmanager-sign remembers), that the chain still leads
// to it. Only the last check catches someone with the database itself, who can rewrite the entries and the head
// together. A head seen before the anchor can't be linked to: Judge tells whether the cut may have taken it.
//
// The head and the entries are read in one snapshot, so entries added meanwhile don't look like a break.
func Verify(ctx context.Context, s *store.Store, who store.Who, chain string, seen *Head) (Head, *Anchor, error) {
	h, a, _, err := Check(ctx, s, who, chain, seen)
	return h, a, err
}

// Check is Verify that also returns the entries it checked, from the same snapshot.
func Check(ctx context.Context, s *store.Store, who store.Who, chain string, seen *Head) (
	Head, *Anchor, []Record, error) {
	head, a, recs, err := check(ctx, s, who, chain, seen)
	if err != nil {
		return head, a, nil, err
	}
	return head, a, recs, nil
}

func check(ctx context.Context, s *store.Store, who store.Who, chain string, seen *Head) (
	Head, *Anchor, []Record, error) {
	var kept Head
	var recs []Record
	var a *Anchor
	found := false
	err := s.TxWith(ctx, snapshot, store.System,
		func(tx pgx.Tx) error {
			var hash []byte
			err := tx.QueryRow(ctx, `SELECT seq, hash FROM audit_heads WHERE chain = $1`, chain).Scan(&kept.Seq, &hash)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
			case err != nil:
				return err
			default:
				found, kept.Chain = true, chain
				copy(kept.Hash[:], hash)
			}
			if err := store.SetWho(ctx, tx, who); err != nil {
				return err
			}
			if a, err = anchorOf(ctx, tx, chain); err != nil {
				return err
			}
			upTo := kept.Seq
			if !found {
				upTo = -1
			}
			recs, err = readTx(ctx, tx, chain, a, upTo, true)
			return err
		})
	if err != nil {
		return Head{}, nil, nil, err
	}
	if !found {
		if len(recs) > 0 || a != nil {
			return Head{}, a, nil, fmt.Errorf("%w: entries without a head", ErrBroken)
		}
		return Head{}, nil, nil, ErrNoChain
	}
	if len(recs) == 0 && !who.System {
		return Head{}, nil, nil, ErrNoChain // not readable by who: say nothing about it
	}
	head := Head{Chain: chain}
	if len(recs) > 0 {
		head.Seq, head.Hash = recs[len(recs)-1].Entry.Seq, recs[len(recs)-1].Hash
	} else if a != nil {
		head.Seq, head.Hash = a.Seq, a.Hash // never so: a cut leaves the newest entry
	}
	if head != kept {
		return head, a, nil, fmt.Errorf("%w: it ends at #%d, the head kept is #%d", ErrBroken, head.Seq, kept.Seq)
	}
	if seen != nil {
		first := int64(1)
		if a != nil {
			first = a.Seq + 1
		}
		switch {
		case seen.Chain != chain || seen.Seq < 1 || seen.Seq > head.Seq:
			return head, a, nil, fmt.Errorf("%w: it no longer leads to the head seen (%s)", ErrBroken, seen)
		case a != nil && seen.Seq == a.Seq:
			if a.Hash != seen.Hash {
				return head, a, nil, fmt.Errorf("%w: its anchor isn't the head seen (%s)", ErrBroken, seen)
			}
		case seen.Seq < first: // cut: Judge
		case recs[seen.Seq-first].Hash != seen.Hash:
			return head, a, nil, fmt.Errorf("%w: it no longer leads to the head seen (%s)", ErrBroken, seen)
		}
	}
	return head, a, recs, nil
}

// CheckWholeEvery is how long a chain shown on a page (Show) counts as checked whole: past it, the next page checks
// it whole again, link by link from its start (or anchor); within it, a page checks only the entries added since,
// linked to where the check before ended. A break in those shows at once, one in older entries (made with the
// database itself) from the next whole check on; the page says when that was.
const CheckWholeEvery = 10 * time.Minute

// Shown is a chain as a page shows it (Show).
type Shown struct {
	Head    Head      // the head the server keeps for it
	Anchor  *Anchor   // the last entry cut off its start, nil when never cut
	Total   int64     // its entries, from the anchor on
	Entries []Record  // the newest of them asked for, newest first, as stored (with their stored hashes)
	Checked time.Time // when it was last checked whole
	Broken  error     // the break a check found (ErrBroken), nil for a whole chain
}

// shown is what the checks of a chain for the pages found: one check of a chain at a time (turn).
type shown struct {
	turn   chan struct{}
	at     time.Time // the last whole check, zero before the first
	anchor *Anchor   // the anchor checked from
	head   Head      // where the checks ended
	broken error     // a break found, kept until the next whole check
}

type shownKey struct {
	s     *store.Store
	chain string
}

var (
	shownMu sync.Mutex
	shownOf = map[shownKey]*shown{}
	clock   = time.Now   // the time of the checks (tests move it)
	walked  atomic.Int64 // the entries the checks linked (for the tests)
)

// Show reads a chain's newest n entries for a page, with what a check of it says (Shown.Broken): whole when it
// wasn't checked whole in the last CheckWholeEvery, else from where the check before ended (CheckWholeEvery). Only
// those n entries are held, never the chain. who decides, through row-level security, which chains can be read:
// ErrNoChain for one there isn't, or that who can't read.
func Show(ctx context.Context, s *store.Store, who store.Who, chain string, n int) (Shown, error) {
	shownMu.Lock()
	c := shownOf[shownKey{s, chain}]
	if c == nil {
		c = &shown{turn: make(chan struct{}, 1)}
		shownOf[shownKey{s, chain}] = c
	}
	shownMu.Unlock()
	select { // the pages that ask meanwhile wait for its end, then check from there
	case c.turn <- struct{}{}:
	case <-ctx.Done():
		return Shown{}, ctx.Err()
	}
	defer func() { <-c.turn }()
	now := clock()
	stale := c.at.IsZero() || now.Sub(c.at) >= CheckWholeEvery
	var out Shown
	var end Head
	found, checked, whole := false, false, false
	err := s.TxWith(ctx, snapshot, store.System, func(tx pgx.Tx) error {
		var hash []byte
		err := tx.QueryRow(ctx, `SELECT seq, hash FROM audit_heads WHERE chain = $1`, chain).Scan(&out.Head.Seq, &hash)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return err
		default:
			found, out.Head.Chain = true, chain
			copy(out.Head.Hash[:], hash)
		}
		if err := store.SetWho(ctx, tx, who); err != nil {
			return err
		}
		if out.Anchor, err = anchorOf(ctx, tx, chain); err != nil {
			return err
		}
		upTo := out.Head.Seq
		if !found {
			upTo = -1
		}
		if out.Entries, err = tail(ctx, tx, chain, upTo, max(n, 1)); err != nil {
			return err
		}
		switch {
		case !found:
			if len(out.Entries) > 0 || out.Anchor != nil {
				out.Broken = fmt.Errorf("%w: entries without a head", ErrBroken)
			}
		case len(out.Entries) == 0 && !who.System: // not readable by who: say nothing about it
		case c.broken != nil && !stale:
			out.Broken = c.broken
		default:
			if end, err = c.check(ctx, tx, out.Head, out.Anchor, stale, &whole); errors.Is(err, ErrBroken) {
				out.Broken = err
			} else if err != nil {
				return err
			}
			checked = true
		}
		if out.Broken == nil && found {
			first := int64(1)
			if out.Anchor != nil {
				first = out.Anchor.Seq + 1
			}
			out.Total = out.Head.Seq - first + 1 // each of them linked, in order
			return nil
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE chain = $1 AND ($2 < 0 OR seq <= $2)`, chain, upTo).
			Scan(&out.Total)
	})
	switch {
	case err != nil:
		return Shown{}, err
	case !found && out.Broken == nil, found && len(out.Entries) == 0 && !who.System:
		return Shown{}, ErrNoChain
	}
	if checked {
		if whole {
			c.at, c.anchor, c.broken = now, out.Anchor, nil
		}
		if out.Broken != nil {
			c.broken = out.Broken
		} else {
			c.head = end
		}
	}
	out.Checked = c.at
	return out, nil
}

// check links a chain up to the head kept: from where the checks before ended, unless stale (whole then, as when
// the chain was cut since or the entry they ended at isn't as it was), which it sets whole for. It returns where it
// ended, ErrBroken for a break.
func (c *shown) check(ctx context.Context, tx pgx.Tx, kept Head, a *Anchor, stale bool, whole *bool) (Head, error) {
	from, prev := int64(1), [32]byte{}
	if a != nil {
		from, prev = a.Seq+1, a.Hash
	}
	after := int64(math.MinInt64) // whole: every entry, one left before the anchor a break too
	if !stale && sameAnchor(c.anchor, a) && c.head.Seq >= from && c.head.Seq <= kept.Seq {
		var hash []byte
		err := tx.QueryRow(ctx, `SELECT hash FROM audit_log WHERE chain = $1 AND seq = $2`, kept.Chain, c.head.Seq).Scan(&hash)
		switch {
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return Head{}, err
		case err == nil && bytes.Equal(hash, c.head.Hash[:]):
			from, prev, after = c.head.Seq+1, c.head.Hash, c.head.Seq
		}
	}
	*whole = after == math.MinInt64
	end, err := walk(ctx, tx, kept.Chain, after, from, prev, kept.Seq)
	if err != nil {
		return Head{}, err
	}
	if end != kept {
		return Head{}, fmt.Errorf("%w: it ends at #%d, the head kept is #%d", ErrBroken, end.Seq, kept.Seq)
	}
	return end, nil
}

func sameAnchor(a, b *Anchor) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Seq == b.Seq && a.Hash == b.Hash
}

// walk links a chain's entries after entry after up to upTo, as they are read, holding none: the first must be from,
// linked to prev. It returns where they end (from-1 and prev when there is none), ErrBroken for a break.
func walk(ctx context.Context, tx pgx.Tx, chain string, after, from int64, prev [32]byte, upTo int64) (Head, error) {
	rows, err := tx.Query(ctx, `SELECT seq, entry, hash FROM audit_log WHERE chain = $1 AND seq > $2 AND seq <= $3
	                            ORDER BY seq`, chain, after, upTo)
	if err != nil {
		return Head{}, err
	}
	defer rows.Close()
	h := Head{Chain: chain, Seq: from - 1, Hash: prev}
	for rows.Next() {
		var seq int64
		var raw, stored []byte
		if err := rows.Scan(&seq, &raw, &stored); err != nil {
			return Head{}, err
		}
		walked.Add(1)
		want := h.Seq + 1
		var e Entry
		if err := json.Unmarshal(raw, &e, json.RejectUnknownMembers(true)); err != nil {
			return Head{}, fmt.Errorf("%w: entry %d: %v", ErrBroken, seq, err)
		}
		next := link(h.Hash[:], raw)
		if e.Seq != seq || seq != want || e.Chain != chain || !bytes.Equal(next[:], stored) {
			return Head{}, fmt.Errorf("%w at entry %d", ErrBroken, want)
		}
		h.Seq, h.Hash = seq, next
	}
	return h, rows.Err()
}

// tail reads a chain's newest n entries up to upTo (all when upTo < 0), newest first, as stored.
func tail(ctx context.Context, tx pgx.Tx, chain string, upTo int64, n int) ([]Record, error) {
	rows, err := tx.Query(ctx, `SELECT entry, hash FROM audit_log WHERE chain = $1 AND ($2 < 0 OR seq <= $2)
	                            ORDER BY seq DESC LIMIT $3`, chain, upTo, n)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Record, error) {
		var r Record
		var stored []byte
		if err := row.Scan(&r.Raw, &stored); err != nil {
			return r, err
		}
		json.Unmarshal(r.Raw, &r.Entry) // best effort: the raw entry and its stored hash are what count
		copy(r.Hash[:], stored)
		return r, nil
	})
}

// Tail returns a chain's newest n entries, newest first, as stored and unchecked (with their stored hashes). who
// decides, through row-level security, which chains can be read.
func Tail(ctx context.Context, s *store.Store, who store.Who, chain string, n int) ([]Record, error) {
	var out []Record
	err := s.TxWith(ctx, snapshot, who, func(tx pgx.Tx) error {
		var err error
		out, err = tail(ctx, tx, chain, -1, n)
		return err
	})
	return out, err
}

// Leeway is how much the clocks of the server and of whoever saw a head may differ, when a cut is judged.
const Leeway = 24 * time.Hour

// ErrSeenWhen means a head seen before a chain's anchor was given without the time it was seen: the cut can't be
// judged against it.
var ErrSeenWhen = errors.New("audit: the head seen is before the chain's cut; give the time it was seen")

// Judge says whether a chain's cut is one its period allows (docs/v1.3.md "26 Retention of logs and output"), keep
// being the period in days in force when it was cut (0: the chain was kept whole then), and, when given, a head seen
// off the server at seenAt (Loki's time, wmanager-sign's own): a cut of a chain kept whole is broken; so is one whose
// anchor passes a head seen less than the period before the cut (less Leeway), as the entries after a head were added
// after it was seen and a cut takes only entries older than the period. A head at or after the anchor is checked by
// Verify.
func Judge(a *Anchor, seen *Head, seenAt time.Time, keep int) error {
	switch {
	case a == nil:
		return nil
	case keep <= 0:
		return fmt.Errorf("%w: it was cut (up to %s) while it was kept whole", ErrBroken, a)
	case seen == nil || seen.Seq >= a.Seq:
		return nil
	case seenAt.IsZero():
		return ErrSeenWhen
	case seenAt.After(a.At.Add(-time.Duration(keep)*24*time.Hour + Leeway)):
		return fmt.Errorf("%w: its cut (up to %s, on %s) passes the head seen at %s (%s), less than its period of %d "+
			"days before", ErrBroken, a, a.At.UTC().Format(time.RFC3339), seenAt.UTC().Format(time.RFC3339), seen, keep)
	}
	return nil
}

// Cut cuts off a chain's entries added more than keep days ago (by the database's clock), but its newest, in the
// transaction tx, which must be the server's own (store.System): through wm_audit_cut, which refuses entries added
// less than 730 days ago, and an entry audit.cut naming the anchor, with the period. It returns the anchor, nil when
// there was nothing to cut.
func Cut(ctx context.Context, tx pgx.Tx, chain, companyID string, keep int) (a *Anchor, cut int64, err error) {
	if keep < 730 {
		return nil, 0, fmt.Errorf("audit: a period of %d days is less than 730", keep)
	}
	// Up to the entry before the first one added since (the times follow the numbers but for transactions side by
	// side, which the first one since bounds), and never the newest
	var upto, from int64
	if err := tx.QueryRow(ctx, `
		SELECT least(coalesce((SELECT min(seq) FROM audit_log
		                       WHERE chain = $1 AND added >= clock_timestamp() - make_interval(days => $2)),
		                      (SELECT max(seq) FROM audit_log WHERE chain = $1)) - 1,
		             (SELECT coalesce(max(seq), 0) - 1 FROM audit_log WHERE chain = $1)),
		       (SELECT coalesce(max(seq), 0) FROM audit_anchors WHERE chain = $1)`,
		chain, keep).Scan(&upto, &from); err != nil {
		return nil, 0, fmt.Errorf("audit: %w", err)
	}
	if upto <= from {
		return nil, 0, nil
	}
	a = &Anchor{}
	var hash []byte
	if err := tx.QueryRow(ctx, `SELECT anchor_seq, anchor_hash FROM wm_audit_cut($1, $2, $3)`, chain, upto, keep).
		Scan(&a.Seq, &hash); err != nil {
		return nil, 0, fmt.Errorf("audit: %w", err)
	}
	copy(a.Hash[:], hash)
	if err := tx.QueryRow(ctx, `SELECT cut_at FROM audit_anchors WHERE chain = $1`, chain).Scan(&a.At); err != nil {
		return nil, 0, fmt.Errorf("audit: %w", err)
	}
	a.Keep = keep
	if _, err := Append(ctx, tx, chain, companyID, "system", "audit.cut", map[string]any{
		"seq": a.Seq, "hash": hex.EncodeToString(a.Hash[:]), "keep_days": keep, "entries": upto - from}); err != nil {
		return nil, 0, err
	}
	return a, upto - from, nil
}

// ExportJSON writes a chain as JSON lines: each entry exactly as hashed, with its hash, so anyone can check it; a
// chain cut first has a line of its anchor, which the first entry links to.
func ExportJSON(w io.Writer, a *Anchor, recs []Record) error {
	if err := anchorLine(w, a); err != nil {
		return err
	}
	for _, r := range recs {
		if err := jsonLine(w, r); err != nil {
			return err
		}
	}
	return nil
}

// anchorLine writes the JSON export's line of a chain's anchor, none when it was never cut.
func anchorLine(w io.Writer, a *Anchor) error {
	if a == nil {
		return nil
	}
	type anchor struct {
		Seq   int64     `json:"seq"`
		Hash  string    `json:"hash"`
		CutAt time.Time `json:"cut_at"`
	}
	line, err := json.Marshal(map[string]anchor{"anchor": {a.Seq, hex.EncodeToString(a.Hash[:]), a.At.UTC()}},
		json.Deterministic(true))
	if err != nil {
		return err
	}
	_, err = w.Write(append(line, '\n'))
	return err
}

// jsonLine writes the JSON export's line of an entry.
func jsonLine(w io.Writer, r Record) error {
	line, err := json.Marshal(struct {
		Entry jsontext.Value `json:"entry"`
		Hash  string         `json:"hash"`
	}{jsontext.Value(r.Raw), hex.EncodeToString(r.Hash[:])}, json.Deterministic(true))
	if err != nil {
		return err
	}
	_, err = w.Write(append(line, '\n'))
	return err
}

// ExportCSV writes a chain as CSV, for a spreadsheet; the JSON export is the one to check hashes with.
func ExportCSV(w io.Writer, recs []Record) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, r := range recs {
		if err := csvRow(cw, r); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

var csvHeader = []string{"seq", "at", "actor", "action", "details", "hash"}

// csvRow writes the CSV export's row of an entry.
func csvRow(cw *csv.Writer, r Record) error {
	details := ""
	if len(r.Entry.Details) > 0 {
		b, err := json.Marshal(r.Entry.Details, json.Deterministic(true))
		if err != nil {
			return err
		}
		details = string(b)
	}
	return cw.Write([]string{fmt.Sprint(r.Entry.Seq), r.Entry.At.Format(time.RFC3339Nano), cell(r.Entry.Actor),
		cell(r.Entry.Action), cell(details), hex.EncodeToString(r.Hash[:])})
}

// ExportPage is how many entries Export reads in each of its transactions.
const ExportPage = 1000

// Export writes a chain as ReadUnchecked and ExportJSON (ExportCSV when asCSV) would, byte for byte, read as
// EachUnchecked reads it: ExportPage entries at a time, each page in a transaction of its own and written after it,
// so that a slow reader holds no pool connection nor snapshot while it writes; the entries up to the newest when it
// began. A cut, or entries gone otherwise, before they are read ends it with ErrChangedWhileRead (what was written
// is then a file cut short: the caller breaks the answer off).
func Export(ctx context.Context, s *store.Store, who store.Who, chain string, asCSV bool, w io.Writer) error {
	return export(ctx, s, who, chain, asCSV, w, ExportPage)
}

// export is Export in pages of n entries.
func export(ctx context.Context, s *store.Store, who store.Who, chain string, asCSV bool, w io.Writer, n int) error {
	var cw *csv.Writer
	err := EachUnchecked(ctx, s, who, chain, n, func(a *Anchor) error {
		if asCSV {
			cw = csv.NewWriter(w)
			return cw.Write(csvHeader)
		}
		return anchorLine(w, a)
	}, func(r Record) error {
		if asCSV {
			return csvRow(cw, r)
		}
		return jsonLine(w, r)
	})
	if err == nil && cw != nil {
		cw.Flush()
		err = cw.Error()
	}
	return err
}

// cell keeps a spreadsheet from reading a value as a formula: text that starts with = + - @ or a tab gets a quote
// in front (a name or a detail can come from a user).
func cell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// MaxAfter is how many entries After returns at most.
const MaxAfter = 1000

// After returns a chain's entries after seq, in order, as stored and unchecked, at most MaxAfter, and its anchor (nil
// when it was never cut): for wmanager-sign, which links them itself, from the anchor when it was cut. who decides,
// through row-level security, which chains can be read.
func After(ctx context.Context, s *store.Store, who store.Who, chain string, seq int64) (*Anchor, [][]byte, error) {
	var out [][]byte
	var a *Anchor
	err := s.TxWith(ctx, snapshot, who, func(tx pgx.Tx) error {
		var err error
		if a, err = anchorOf(ctx, tx, chain); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT entry FROM audit_log WHERE chain = $1 AND seq > $2 ORDER BY seq LIMIT $3`,
			chain, seq, MaxAfter)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[[]byte])
		return err
	})
	return a, out, err
}
