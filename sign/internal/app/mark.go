package app

import (
	"context"
	"encoding/json/v2"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/sign/internal/api"
	"github.com/lechup/wmanager/sign/internal/home"
	"github.com/lechup/wmanager/verify"
)

// A lost computer's marks (v1.2, requirement 30; decided 2026-12-05, docs/v1.2.md "30 A lost computer"): an
// administrator marks a computer in the panel, which makes a draft, and signs it here. wmanager-sign shows the
// computer's name from the state verified here (against a server's swap) and what will happen, and asks for the first
// 8 characters of its id, which the panel shows (against a slip), before it signs a lost, a lost that wipes, or a
// found. The server keeps every mark and gives the computer its newest by signing time.

// lostDraft is the panel's draft of a lost mark; foundDraft of a found.
type lostDraft struct {
	Computer string `json:"computer"`
	Action   string `json:"action"`
	Message  string `json:"message"`
}

type foundDraft struct {
	Computer string `json:"computer"`
}

// heldMark is a computer's mark the server gave, checked here: standing (by the newest admin list), or ended (it
// checked under the list it names, which a later list dropped the key of), with who signed it.
type heldMark struct {
	signed verify.Signed
	mark   *verify.Mark
	ended  bool
	signer string
}

// checkedMarks are the company's marks the server has, each checked here; one that checks under no list (forged, or
// of another company) is left out. By computer, the newest by its signing time first.
func (a *App) checkedMarks(ctx context.Context, s *session, c api.Company, ch *verify.Chain) (map[string][]heldMark, error) {
	signed, err := s.client.Marks(ctx, c.ID)
	if err != nil {
		return nil, a.apiErr(s, err)
	}
	out := map[string][]heldMark{}
	for _, sg := range signed {
		hm := heldMark{signed: sg}
		if m, err := ch.VerifyMark(sg); err == nil {
			hm.mark = m
		} else if m, err := verify.ParseMark(sg.Statement); err == nil && m.Admins >= 1 && m.Admins <= int64(len(ch.Lists)) {
			// Under the chain as it was when it was signed
			then := &verify.Chain{Company: ch.Company, Lists: ch.Lists[:m.Admins], Signed: ch.Signed[:m.Admins]}
			if m, err := then.VerifyMark(sg); err == nil {
				hm.mark, hm.ended = m, true
			}
		}
		if hm.mark == nil {
			continue
		}
		hm.signer = formerSigner(ch, sg)
		out[hm.mark.Computer] = append(out[hm.mark.Computer], hm)
	}
	for id := range out {
		slices.SortFunc(out[id], func(x, y heldMark) int { return y.mark.SignedAt.Compare(x.mark.SignedAt) })
	}
	return out, nil
}

// signMark signs a lost or found mark from the panel's draft, after showing the computer by its name in the state
// verified here, its marks so far and what will happen, with the start of its id typed.
func (a *App) signMark(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain,
	b *base, d api.Draft) error {
	next := verify.Mark{Format: verify.Format, Type: d.Type, Company: ch.CompanyID(), Admins: ch.Current().Sequence}
	if d.Type == verify.TypeLost {
		var dr lostDraft
		if err := json.Unmarshal(d.Body, &dr, json.RejectUnknownMembers(true)); err != nil {
			return a.fail("err.baddraft", show.Clip(err.Error(), 200))
		}
		next.Computer, next.Action, next.Message = dr.Computer, dr.Action, dr.Message
	} else {
		var dr foundDraft
		if err := json.Unmarshal(d.Body, &dr, json.RejectUnknownMembers(true)); err != nil {
			return a.fail("err.baddraft", show.Clip(err.Error(), 200))
		}
		next.Computer = dr.Computer
	}
	if b.st == nil {
		return a.fail("err.nostate", show.Visible(h.Name))
	}
	i := slices.IndexFunc(b.st.Computers, func(x verify.Computer) bool { return x.ID == next.Computer })
	if i < 0 {
		return a.fail("err.markcomputer", show.Clip(next.Computer, 64))
	}
	name := b.st.Computers[i].Name
	marks, err := a.checkedMarks(ctx, s, c, ch)
	if err != nil {
		return err
	}
	if err := a.checkClock(ctx, s); err != nil {
		return err
	}
	next.SignedAt = a.signedAt()
	if have := marks[next.Computer]; len(have) > 0 && !next.SignedAt.After(have[0].mark.SignedAt) {
		return a.fail("err.markolder", show.Visible(name), a.when(have[0].mark.SignedAt))
	}
	raw, err := verify.Marshal(next)
	if err != nil {
		return err
	}
	if _, err := verify.ParseMark(raw); err != nil {
		return a.fail("err.badmark", err.Error())
	}

	a.say("mark."+next.Type+".head", show.Visible(h.Name), verify.Fingerprint(ch.Company))
	a.say("mark.computer", show.Visible(name), next.Computer[:8])
	if b.foreign {
		a.say("mark.foreignstate", show.Visible(b.foreignBy))
	}
	a.showMarks(marks[next.Computer])
	switch {
	case next.Type == verify.TypeFound:
		a.say("mark.found")
	case next.Action == verify.MarkWipe:
		a.say("mark.wipe")
	default:
		a.say("mark.lock")
	}
	if next.Message != "" {
		a.say("mark.message", show.Visible(next.Message))
	} else if next.Type == verify.TypeLost {
		a.say("mark.nomessage")
	}
	got, err := a.ask("mark.typeid", show.Visible(name))
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(got), next.Computer[:8]) {
		return a.fail("err.markid", show.Visible(name))
	}
	if ok, err := a.confirm("sign.confirm"); err != nil || !ok {
		if err == nil {
			a.say("sign.cancelled")
		}
		return err
	}
	if err := a.signAndGiveMark(ctx, s, c, ch, raw, d.ID); err != nil {
		return err
	}
	a.say("mark.signed", show.Visible(name), show.Visible(h.Name))
	return nil
}

// signAndGiveMark signs a mark's bytes with a key of the newest admin list, checks it, and gives it to the server
// (with its draft, or "").
func (a *App) signAndGiveMark(ctx context.Context, s *session, c api.Company, ch *verify.Chain, raw []byte, draft string) error {
	signed, err := a.signAsAdmin(s, ch, raw)
	if err != nil {
		return err
	}
	if _, err := ch.VerifyMark(signed); err != nil {
		return err
	}
	if err := s.client.SubmitMark(ctx, c.ID, signed, draft); err != nil {
		if api.Status(err) == http.StatusConflict || api.Status(err) == http.StatusNotFound {
			return a.fail("err.nottaken", err.Error())
		}
		return a.apiErr(s, err)
	}
	return nil
}

// showMarks says a computer's marks so far, the newest first (at most 3).
func (a *App) showMarks(have []heldMark) {
	if len(have) == 0 {
		a.say("mark.none")
		return
	}
	for i, hm := range have {
		if i == 3 {
			a.say("mark.more", len(have)-3)
			break
		}
		what := a.t("mark.is.found")
		if hm.mark.Type == verify.TypeLost {
			what = a.t("mark.is." + hm.mark.Action)
		}
		key := "mark.had"
		if hm.ended {
			key = "mark.hadended"
		}
		a.say(key, what, a.when(hm.mark.SignedAt), show.Visible(hm.signer))
	}
}

// remark offers to sign again, under the newest admin list, each computer's mark that stood until a list dropped its
// signer's key: a lost (a found ended changes nothing, as no mark stands). Each is shown and asked for on its own: a
// key dropped may have been stolen, and its mark the thief's. Computers the state verified here doesn't list are left.
func (a *App) remark(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain) error {
	b, err := a.loadStateOnly(ctx, s, c, h, ch)
	if err != nil || b.st == nil {
		return err
	}
	marks, err := a.checkedMarks(ctx, s, c, ch)
	if err != nil {
		return err
	}
	checked := false
	for _, id := range slices.Sorted(maps.Keys(marks)) {
		newest := marks[id][0]
		i := slices.IndexFunc(b.st.Computers, func(x verify.Computer) bool { return x.ID == id })
		if !newest.ended || newest.mark.Type != verify.TypeLost || i < 0 {
			continue
		}
		name := b.st.Computers[i].Name
		a.say("remark.head", show.Visible(name), a.t("mark.is."+newest.mark.Action), a.when(newest.mark.SignedAt), show.Visible(newest.signer))
		if newest.mark.Message != "" {
			a.say("mark.message", show.Visible(newest.mark.Message))
		}
		ok, err := a.confirm("remark.ask", show.Visible(name))
		if err != nil {
			return err
		}
		if !ok {
			a.say("remark.later", show.Visible(name))
			continue
		}
		if !checked {
			if err := a.checkClock(ctx, s); err != nil {
				return err
			}
			checked = true
		}
		next := *newest.mark
		next.SignedAt, next.Admins = a.signedAt(), ch.Current().Sequence
		raw, err := verify.Marshal(next)
		if err != nil {
			return err
		}
		if err := a.signAndGiveMark(ctx, s, c, ch, raw, ""); err != nil {
			return err
		}
		a.say("mark.signed", show.Visible(name), show.Visible(h.Name))
	}
	return nil
}

// lostComputers are the computers whose newest mark checked here is a lost, an ended one too (only a found ends it,
// as the server's cut-off goes), for wmanager-sign wireguard.
func lostComputers(marks map[string][]heldMark) map[string]bool {
	out := map[string]bool{}
	for id, ms := range marks {
		if ms[0].mark.Type == verify.TypeLost {
			out[id] = true
		}
	}
	return out
}
