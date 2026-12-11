package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/sign/internal/api"
	"github.com/lechup/wmanager/sign/internal/home"
	"github.com/lechup/wmanager/verify"
)

// ErrAuditBroken is a company's audit log whose history no longer leads to the entry seen here.
var ErrAuditBroken = errors.New("the audit log's history doesn't lead to the entry seen")

// auditEntry is what wmanager-sign reads of an audit entry: its place.
type auditEntry struct {
	Seq   int64  `json:"seq"`
	Chain string `json:"chain"`
}

func link(prev [32]byte, raw []byte) [32]byte {
	d := sha256.New()
	d.Write(prev[:])
	d.Write(raw)
	var h [32]byte
	d.Sum(h[:0])
	return h
}

func headString(h home.AuditHead) string {
	return fmt.Sprintf("%d:%s", h.Seq, hex.EncodeToString(h.Hash[:]))
}

// auditHistory links the company's whole audit log as the server hands it out, from its first entry, or from its
// anchor once its start was cut (v1.3, 26b), each to the one before (the SHA-256 of the hash before and the entry's
// bytes). It returns the newest entry, the anchor (nil: never cut) and the hash at entry at (the anchor's when at is
// it; zero when at is before it), or why the history doesn't link. A cut made while the pages are read (the anchor
// moved) starts the reading again, once; a cut never takes the newest entry.
func (a *App) auditHistory(ctx context.Context, s *session, c api.Company, at int64) (head home.AuditHead,
	anchor *home.AuditHead, hashAt [32]byte, broken string, err error) {
	for try := 0; ; try++ {
		var moved bool
		head, anchor, hashAt, broken, moved, err = a.readAudit(ctx, s, c, at)
		if err != nil || !moved || try > 0 {
			return head, anchor, hashAt, broken, err
		}
	}
}

func (a *App) readAudit(ctx context.Context, s *session, c api.Company, at int64) (head home.AuditHead,
	anchor *home.AuditHead, hashAt [32]byte, broken string, moved bool, err error) {
	chain := "company:" + c.ID
	var prev [32]byte
	var seq int64
	for first := true; ; first = false {
		an, entries, err := s.client.AuditAfter(ctx, c.ID, seq)
		if err != nil {
			return head, nil, hashAt, "", false, a.apiErr(s, err)
		}
		var got *home.AuditHead
		if an != nil {
			h, err := hex.DecodeString(an.Hash)
			if err != nil || len(h) != 32 || an.Seq < 1 {
				return head, nil, hashAt, a.t("audit.badanchor"), false, nil
			}
			got = &home.AuditHead{Seq: an.Seq}
			copy(got.Hash[:], h)
		}
		// The anchor, with the first page: the entries after 0 are those after it
		if first && got != nil {
			anchor = got
			prev, seq = anchor.Hash, anchor.Seq
			if seq == at {
				hashAt = prev
			}
		}
		if (!first && (got == nil) != (anchor == nil)) || (got != nil && anchor != nil && *got != *anchor) {
			moved = true
		}
		if len(entries) == 0 {
			break
		}
		for _, raw := range entries {
			var e auditEntry
			if json.Unmarshal(raw, &e) != nil {
				return head, anchor, hashAt, a.t("audit.notentry", seq+1), moved, nil
			}
			if e.Seq != seq+1 || e.Chain != chain {
				return head, anchor, hashAt, a.t("audit.gap", seq+1), moved, nil
			}
			prev, seq = link(prev, raw), e.Seq
			if seq == at {
				hashAt = prev
			}
		}
	}
	if anchor != nil && seq == anchor.Seq {
		return head, anchor, hashAt, a.t("audit.cutnewest", anchor.Seq), moved, nil
	}
	return home.AuditHead{Seq: seq, Hash: prev}, anchor, hashAt, "", moved, nil
}

// auditKeep is the audit log's period the company's newest state held here signs, in days (0: kept whole, as with
// no state, or one before v1.3).
func auditKeep(h *home.Company) int {
	if s := home.Newer(h.State, h.Mine); s != nil {
		if st, err := verify.ParseState(s.Statement); err == nil {
			return st.AuditKeep
		}
	}
	return 0
}

// AuditLeeway is how much this computer's clock and the server's may differ when a cut is judged.
const AuditLeeway = 24 * time.Hour

// judgeCut says why a new cut of the log's start (its anchor) isn't one the signed period of keep days allows, or "":
// none of a log kept whole; none passing an entry seen here less than the period ago (with AuditLeeway), as the
// entries after one were added after it was seen and a cut takes only entries older than the period (those of a
// history replaced by audit accept too: its numbers after one were added after it was seen all the same); none
// standing on an entry seen here with another hash (but one of a history replaced). A head seen before v1.3 has no
// time: it counts as seen now.
func (a *App) judgeCut(anchor *home.AuditHead, keep int, seen []home.AuditHead, now time.Time) string {
	if anchor == nil {
		return ""
	}
	if keep <= 0 {
		return a.t("audit.cutwhole", anchor.Seq)
	}
	since := now.Add(-time.Duration(keep)*24*time.Hour + AuditLeeway)
	for _, h := range seen {
		at := h.At
		if at.IsZero() {
			at = now
		}
		switch {
		case h.Seq == anchor.Seq && h.Hash != anchor.Hash && !h.Replaced:
			return a.t("audit.cutchanged", anchor.Seq)
		case h.Seq < anchor.Seq && at.After(since):
			return a.t("audit.cutpasses", anchor.Seq, h.Seq, at.Local().Format("2006-01-02 15:04"), keep)
		}
	}
	return ""
}

// checkAudit links the company's whole audit log, as the server hands it out, and checks that it leads to the
// newest entry seen here from this server (docs/architecture.md, "The server inside"): a history that doesn't was
// changed, or restored from an older backup. A log whose start was cut (v1.3, 26b) is linked from its anchor, and the
// cut judged by the period the newest state held here signs and the entries seen here within it (judgeCut). The
// entry seen moves forward only along a history that leads from it. It returns the newest entry, how many are new
// (linked here: none cut), and the anchor's number (0: not cut); a history that doesn't lead to the entry seen, or a
// cut the period doesn't allow, is said, and is ErrAuditBroken.
func (a *App) checkAudit(ctx context.Context, s *session, c api.Company, h *home.Company,
	ch *verify.Chain) (home.AuditHead, int64, int64, error) {
	seen, kept := h.Audits[s.client.Server]
	head, anchor, hashAt, broken, err := a.auditHistory(ctx, s, c, seen.Seq)
	if err != nil {
		return head, 0, 0, err
	}
	// A cut is judged when it is new: the first time a log is seen, nothing here judges it (as its history before
	// isn't); an anchor taken here before was judged then, by the period of then
	keep, now := auditKeep(h), a.Now()
	judged := anchor
	if was, ok := h.AuditAnchors[s.client.Server]; ok && anchor != nil && anchor.Seq <= was.Seq {
		if anchor.Seq == was.Seq && anchor.Hash != was.Hash && broken == "" {
			broken = a.t("audit.cutchanged", anchor.Seq)
		}
		judged = nil
	}
	if broken == "" && kept {
		broken = a.judgeCut(judged, keep, append(slices.Clone(h.AuditSeen[s.client.Server]), seen), now)
	}
	from := int64(0)
	if anchor != nil {
		from = anchor.Seq
	}
	switch {
	case broken != "" && !kept:
		a.say("audit.brokenfirst", show.Visible(h.Name), broken)
		return head, 0, 0, ErrAuditBroken
	case broken != "":
	case kept && head.Seq < seen.Seq:
		broken = a.t("audit.shorter", head.Seq)
	case kept && seen.Seq >= from && hashAt != seen.Hash:
		broken = a.t("audit.changed", seen.Seq)
	}
	if broken != "" {
		a.say("audit.broken", show.Visible(h.Name), headString(seen), broken, show.Visible(h.Name))
		return seen, 0, 0, ErrAuditBroken
	}
	head.At = now
	h.SeeAudit(s.client.Server, head, anchor, keep)
	if err := a.Home.SetCompany(h, ch); err != nil {
		return head, 0, 0, err
	}
	return head, max(head.Seq-max(seen.Seq, from), 0), from, nil
}

// acceptAudit takes the server's audit log as it is now, after showing the entry seen and the server's newest:
// for a server moved or restored, whose history no longer leads to the entry seen.
func (a *App) acceptAudit(ctx context.Context, which string) error {
	s, err := a.connected()
	if err != nil {
		return err
	}
	c, h, ch, err := a.held(ctx, s, which)
	if err != nil {
		return err
	}
	seen, kept := h.Audits[s.client.Server]
	head, anchor, _, broken, err := a.auditHistory(ctx, s, c, 0)
	if err != nil {
		return err
	}
	head.At = a.Now()
	if broken != "" {
		return a.fail("audit.cantaccept", show.Visible(h.Name), broken)
	}
	if kept {
		a.say("audit.seen", headString(seen))
	}
	if anchor != nil {
		a.say("audit.nowcut", anchor.Seq, headString(head))
	} else {
		a.say("audit.now", headString(head))
	}
	if ok, err := a.confirm("audit.confirm"); err != nil || !ok {
		if err == nil {
			a.say("sign.cancelled")
		}
		return err
	}
	h.AcceptAudit(s.client.Server, head, anchor)
	if err := a.Home.SetCompany(h, ch); err != nil {
		return err
	}
	a.say("audit.accepted", show.Visible(h.Name), headString(head))
	return nil
}
