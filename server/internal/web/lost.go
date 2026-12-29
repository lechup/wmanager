package web

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// A lost computer in the panel (v1.2, requirement 30; decided 2026-12-05, docs/v1.2.md "30 A lost computer"): on the
// computer's page, its marks (the newest first, who signed them); for the company's administrators, the forms that
// make a lost's or a found's draft for wmanager-sign, the public addresses it contacted the server from while marked
// lost, and what it held that is to be changed. The panel only prepares: wmanager-sign shows the computer by its name
// in the state it verified, and signs with the start of its id typed.

// LostPart is the computer page's lost computer section.
type LostPart struct {
	Marks []statements.Mark // the newest first
	// Lost: its newest mark is a lost (an ended one too, as the server's cut-off goes); Wipe: one that wipes
	Lost, Wipe bool
	// FoundEnded: its newest mark is a found that ended (a later admin list dropped its signer's key), which a found
	// signed again confirms: a wmanager-sign that first saw it after the key was dropped doesn't count it
	FoundEnded bool
	// AgentOld: marked lost while its agent doesn't ask for marks (older than v1.2): it acts once it updates
	AgentOld bool
	// Home: Windows Home by its inventory (no BitLocker lock: a shutdown at each start); NoBitLocker: its system
	// drive's protection isn't on, by its inventory (a shutdown at each start; readable until a reset formats it)
	Home, NoBitLocker bool
	Addresses         []computers.Address  // administrators only
	Held              *statements.Held     // administrators only, while it is marked lost
	Step              *statements.MarkStep // the computer's last step report (nil: none)
	Saved             string               // the start of its id, when a mark's draft was just made
	Error             string               // a message key, when the form was refused
}

// lostPart is the section for the computer's page.
func (s *Server) lostPart(r *http.Request, ses auth.Session, companyID string, pc computers.Computer, admin bool, report *inventory.Report) (LostPart, error) {
	p := LostPart{Saved: r.URL.Query().Get("marksaved"), Error: markErrors[r.URL.Query().Get("markerror")]}
	if len(p.Saved) != 8 || !strings.HasPrefix(pc.ID, p.Saved) {
		p.Saved = ""
	}
	var err error
	if p.Marks, err = statements.Marks(r.Context(), s.Store, ses.AccountID, companyID, pc.ID, false); err != nil {
		return p, err
	}
	for i, m := range p.Marks {
		if m.Signer == "" { // a key the admin lists held here don't name: its id's start
			p.Marks[i].Signer = "key " + m.SignedBy[:min(len(m.SignedBy), 16)]
		}
	}
	if p.Step, err = statements.LastMarkStep(r.Context(), s.Store, ses.AccountID, companyID, pc.ID); err != nil {
		return p, err
	}
	if len(p.Marks) > 0 && p.Marks[0].Type == verify.TypeLost {
		p.Lost, p.Wipe = true, p.Marks[0].Action == verify.MarkWipe
		p.AgentOld = !pc.TakesMarks
	}
	p.FoundEnded = len(p.Marks) > 0 && p.Marks[0].Type == verify.TypeFound && p.Marks[0].Ended
	if report != nil {
		sys, _ := report.Inventory["system"].(map[string]any)
		edition, _ := sys["edition"].(string)
		p.Home = strings.HasPrefix(edition, "Core")
		p.NoBitLocker = !systemDriveProtected(report.Inventory)
	}
	if !admin {
		return p, nil
	}
	if p.Addresses, err = computers.Addresses(r.Context(), s.Store, ses.AccountID, companyID, pc.ID, s.Auth.Now()); err != nil {
		return p, err
	}
	if p.Lost {
		held, err := statements.HeldOf(r.Context(), s.Store, ses.AccountID, companyID, pc.ID)
		if err != nil {
			return p, err
		}
		p.Held = &held
	}
	return p, nil
}

// systemDriveProtected says whether an inventory's system drive has BitLocker's protection on.
func systemDriveProtected(inv map[string]any) bool {
	drives, _ := inv["bitlocker"].(map[string]any)
	for _, d := range drives {
		drive, _ := d.(map[string]any)
		if drive["type"] == "system" {
			return drive["protection"] == "on"
		}
	}
	return false
}

// markErrors are the refusals of the forms, by the code in the page's address.
var markErrors = map[string]string{"notinstate": "lost.notinstate", "message": "lost.badmessage", "action": "lost.badaction",
	"removed": "lost.removed", "wiping": "lost.wiping", "notlost": "lost.notlost", "toomany": "jobs.toomany"}

// markLost makes the draft of a lost mark (lock or wipe, with the recovery screen's message), and markFound of a
// found, for one of the company's administrators: for a computer of the newest state, which wmanager-sign shows it by,
// still enrolled; a lost not over a wipe (only a found ends that), a found over a lost or over a found that ended (to
// confirm it again, LostPart.FoundEnded). wmanager-sign is the gate: this only spares an administrator a draft it would
// refuse, or one that changes nothing.
func (s *Server) markLost(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.markDraft(w, r, ses, verify.TypeLost)
}

func (s *Server) markFound(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.markDraft(w, r, ses, verify.TypeFound)
}

func (s *Server) markDraft(w http.ResponseWriter, r *http.Request, ses auth.Session, typ string) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if c.Role != "admin" {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	computer := r.PathValue("computer")
	page := "/c/" + c.ID + "/computer/" + url.PathEscape(computer)
	refuse := func(code string) { http.Redirect(w, r, page+"?markerror="+code+"#lost", http.StatusSeeOther) }
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if st == nil || !slices.ContainsFunc(st.Computers, func(pc verify.Computer) bool { return pc.ID == computer }) {
		refuse("notinstate")
		return
	}
	list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !slices.ContainsFunc(list, func(pc computers.Computer) bool { return pc.ID == computer }) {
		refuse("removed")
		return
	}
	marks, err := statements.Marks(r.Context(), s.Store, ses.AccountID, c.ID, computer, true)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	lost := len(marks) > 0 && marks[0].Type == verify.TypeLost
	foundEnded := len(marks) > 0 && marks[0].Type == verify.TypeFound && marks[0].Ended
	switch {
	case typ == verify.TypeLost && lost && marks[0].Action == verify.MarkWipe:
		refuse("wiping")
		return
	case typ == verify.TypeFound && !lost && !foundEnded:
		refuse("notlost")
		return
	}
	body := map[string]any{"computer": computer}
	if typ == verify.TypeLost {
		action, message := r.PostFormValue("action"), strings.TrimSpace(r.PostFormValue("message"))
		if action != verify.MarkLock && action != verify.MarkWipe {
			refuse("action")
			return
		}
		if verify.CheckMarkMessage(message) != nil {
			refuse("message")
			return
		}
		body["action"], body["message"] = action, message
	}
	raw, err := json.Marshal(body)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	switch _, err := statements.SaveDraft(r.Context(), s.Store, ses.AccountID, c.ID, typ, raw); {
	case errors.Is(err, statements.ErrTooMany):
		refuse("toomany")
		return
	case errors.Is(err, statements.ErrNotAdmin), errors.Is(err, statements.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, page+"?marksaved="+computer[:8]+"#lost", http.StatusSeeOther)
}
