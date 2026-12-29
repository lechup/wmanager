package app

import (
	"context"
	"encoding/json/v2"
	"errors"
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
// computer's name from the state verified here (against a server's swap; never a state of a key removed since, which
// names the computers as it liked) and what will happen, and asks for the first 8 characters of its id, which the
// panel shows (against a slip), before it signs a lost, a lost that wipes, or a found. The server keeps every mark
// and gives the computer its newest by signing time. The newest mark of each computer seen or signed here is kept
// (home.Company.Marks): a server that no longer shows it withholds it, and it is said.

// lostDraft is the panel's draft of a lost mark; foundDraft of a found.
type lostDraft struct {
	Computer string `json:"computer"`
	Action   string `json:"action"`
	Message  string `json:"message"`
}

type foundDraft struct {
	Computer string `json:"computer"`
}

// heldMark is a computer's mark, checked here: standing (by the newest admin list), or ended (it checks under the
// lists up to one that dropped its signer's key), with who signed it (their name in the list it names); withheld: kept
// here, and not among those the server gives. unproven: a found that ended and was first seen here after its signer's
// key was dropped (not the mark kept here for its computer): the holder of a dropped key can sign one with any time
// before the list that dropped it, so it ends no lost. A lost seen so is taken as it is: it can only keep a computer
// lost (no peer in wireguard), the safe side.
type heldMark struct {
	signed   verify.Signed
	mark     *verify.Mark
	ended    bool
	withheld bool
	unproven bool
	signer   string
}

// counts is whether a mark takes part when a computer's newest mark is picked: every mark but an unproven found.
func (hm heldMark) counts() bool { return !hm.unproven }

// errNotTaken is a mark the server refused.
var errNotTaken = errors.New("the server didn't take the mark")

// classifyMark checks a mark against the longest start of the chain it checks under, its signature before anything
// of it is read: under the whole chain it stands; under a shorter one it ended, when the next list dropped its
// signer's key. One signed later than MarkAhead past that list never stood (a removed key's, signed after it was
// removed: a server took none such): it counts as one that checks under none, and is left out.
func classifyMark(ch *verify.Chain, sg verify.Signed) (heldMark, bool) {
	for i := len(ch.Lists); i >= 1; i-- {
		start := &verify.Chain{Company: ch.Company, Lists: ch.Lists[:i], Signed: ch.Signed[:i]}
		m, err := start.VerifyMark(sg)
		if err != nil {
			continue
		}
		hm := heldMark{signed: sg, mark: m, ended: i < len(ch.Lists), signer: signerIn(ch.Lists[m.Admins-1], sg.Key)}
		if hm.ended && m.SignedAt.After(ch.Lists[i].SignedAt.Add(verify.MarkAhead)) {
			return heldMark{}, false
		}
		return hm, true
	}
	return heldMark{}, false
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

// checkedMarks are the company's marks the server has, each checked here (one that checks under no list, forged or of
// another company, is left out), and the newest of each computer kept here when the server doesn't give it (withheld).
// By computer, the newest by its signing time first, the unproven ones after the others: the first is the newest that
// counts (unless none does). The newest of each that counts is kept here from now.
func (a *App) checkedMarks(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain) (map[string][]heldMark, error) {
	signed, err := s.client.Marks(ctx, c.ID)
	if err != nil {
		return nil, a.apiErr(s, err)
	}
	out := map[string][]heldMark{}
	given := map[[32]byte]bool{}
	for _, sg := range signed {
		if hm, ok := classifyMark(ch, sg); ok {
			kept, held := h.Marks[hm.mark.Computer]
			hm.unproven = hm.ended && hm.mark.Type == verify.TypeFound && (!held || kept.Hash() != sg.Hash())
			out[hm.mark.Computer] = append(out[hm.mark.Computer], hm)
			given[sg.Hash()] = true
		}
	}
	for _, sg := range h.Marks {
		if hm, ok := classifyMark(ch, sg); ok && !given[sg.Hash()] {
			hm.withheld = true
			out[hm.mark.Computer] = append(out[hm.mark.Computer], hm)
		}
	}
	if h.Marks == nil {
		h.Marks = map[string]verify.Signed{}
	}
	for id := range out {
		slices.SortFunc(out[id], func(x, y heldMark) int {
			if x.counts() != y.counts() {
				if x.counts() {
					return -1
				}
				return 1
			}
			return y.mark.SignedAt.Compare(x.mark.SignedAt)
		})
		if out[id][0].counts() {
			h.Marks[id] = out[id][0].signed
		}
	}
	if len(out) > 0 {
		if err := a.Home.SetCompany(h, ch); err != nil {
			return nil, err
		}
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
	// A removed key's state names the computers as it liked: the name, the only guard against a server's swap (the
	// panel shows any id), isn't taken from it
	if b.foreign {
		return a.fail("err.markforeign", show.Visible(h.Name), show.Visible(b.foreignBy))
	}
	i := slices.IndexFunc(b.st.Computers, func(x verify.Computer) bool { return x.ID == next.Computer })
	if i < 0 {
		return a.fail("err.markcomputer", show.Clip(next.Computer, 64))
	}
	name := b.st.Computers[i].Name
	marks, err := a.checkedMarks(ctx, s, c, h, ch)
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
	if err := a.signAndGiveMark(ctx, s, c, h, ch, raw, d.ID); err != nil {
		return err
	}
	a.say("mark.signed", show.Visible(name), show.Visible(h.Name))
	return nil
}

// signAndGiveMark signs a mark's bytes with a key of the newest admin list, checks it, gives it to the server (with
// its draft, or ""), and keeps it here as its computer's newest (errNotTaken: the server refused it).
func (a *App) signAndGiveMark(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain, raw []byte, draft string) error {
	signed, err := a.signAsAdmin(s, ch, raw)
	if err != nil {
		return err
	}
	m, err := ch.VerifyMark(signed)
	if err != nil {
		return err
	}
	if err := s.client.SubmitMark(ctx, c.ID, signed, draft); err != nil {
		if api.Status(err) == http.StatusConflict || api.Status(err) == http.StatusNotFound {
			return a.failAs(errNotTaken, "err.nottaken", err.Error())
		}
		return a.apiErr(s, err)
	}
	if h.Marks == nil {
		h.Marks = map[string]verify.Signed{}
	}
	h.Marks[m.Computer] = signed
	return a.Home.SetCompany(h, ch)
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
		key := "mark.had"
		switch {
		case hm.withheld:
			key = "mark.hadwithheld"
		case hm.unproven:
			key = "mark.hadunproven"
		case hm.ended:
			key = "mark.hadended"
		}
		a.say(key, a.markWhat(hm.mark), a.when(hm.mark.SignedAt), show.Visible(hm.signer))
	}
}

// markWhat is what a mark says, in words.
func (a *App) markWhat(m *verify.Mark) string {
	if m.Type == verify.TypeLost {
		return a.t("mark.is." + m.Action)
	}
	return a.t("mark.is.found")
}

// remark offers to sign again, under the newest admin list, each computer's mark that stood until a list dropped its
// signer's key: a lost (a found ended changes nothing, as no mark stands). Each is shown and asked for on its own: a
// key dropped may have been stolen, and its mark the thief's; a found after it not counted here (unproven) is shown
// too, as it may be genuine (seen first after its key was dropped). Nothing is offered with a state of a removed key
// (its names aren't taken), for a computer the state doesn't list, or for one whose newest mark seen here the server
// no longer gives (a later found withheld would otherwise be overridden). b is the state as loaded (nil: loaded here).
func (a *App) remark(ctx context.Context, s *session, c api.Company, h *home.Company, ch *verify.Chain, b *base) error {
	if b == nil {
		var err error
		if b, err = a.loadStateOnly(ctx, s, c, h, ch); err != nil {
			return err
		}
	}
	if b.st == nil {
		return nil
	}
	marks, err := a.checkedMarks(ctx, s, c, h, ch)
	if err != nil {
		return err
	}
	checked := false
	for _, id := range slices.Sorted(maps.Keys(marks)) {
		newest := marks[id][0] // the newest that counts: an unproven found doesn't hide a lost it would end
		i := slices.IndexFunc(b.st.Computers, func(x verify.Computer) bool { return x.ID == id })
		if i < 0 || !newest.counts() {
			continue
		}
		name := b.st.Computers[i].Name
		if newest.withheld {
			a.say("remark.withheld", show.Visible(name), a.markWhat(newest.mark), a.when(newest.mark.SignedAt), show.Visible(newest.signer))
			continue
		}
		if !newest.ended || newest.mark.Type != verify.TypeLost {
			continue
		}
		if b.foreign {
			a.say("remark.foreign", show.Visible(h.Name), show.Visible(b.foreignBy))
			return nil
		}
		a.say("remark.head", show.Visible(name), a.markWhat(newest.mark), a.when(newest.mark.SignedAt), show.Visible(newest.signer))
		if newest.mark.Message != "" {
			a.say("mark.message", show.Visible(newest.mark.Message))
		}
		// A found after it that isn't counted (first seen after its key was dropped) may be genuine: said before asking
		if f := unprovenFound(marks[id]); f != nil {
			a.say("remark.unproven", show.Visible(name), a.when(f.mark.SignedAt), show.Visible(f.signer))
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
		// One the server refuses is said, and the others still offered: the admin list is signed already
		if err := a.signAndGiveMark(ctx, s, c, h, ch, raw, ""); errors.Is(err, errNotTaken) {
			a.say("line", err.Error())
			continue
		} else if err != nil {
			return err
		}
		a.say("mark.signed", show.Visible(name), show.Visible(h.Name))
	}
	return nil
}

// lostComputers are the computers whose newest mark checked here that counts is a lost, an ended one too (only a found
// ends it, as the server's cut-off goes; an unproven found doesn't), for wmanager-sign wireguard.
func lostComputers(marks map[string][]heldMark) map[string]bool {
	out := map[string]bool{}
	for id, ms := range marks {
		if ms[0].counts() && ms[0].mark.Type == verify.TypeLost {
			out[id] = true
		}
	}
	return out
}

// unprovenFound is a lost computer's unproven found newer than its lost, which would have ended it; nil for none.
func unprovenFound(ms []heldMark) *heldMark {
	for i := range ms {
		if ms[i].unproven && ms[i].mark.SignedAt.After(ms[0].mark.SignedAt) {
			return &ms[i]
		}
	}
	return nil
}
