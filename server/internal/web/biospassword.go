package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
)

// Each computer's own BIOS password in the panel (v1.4, part 33c-3; decided 2026-12-19, docs/v1.4.md "Drivers and
// BIOS"): on the computer's page and its equipment's record, which ones the server holds and since when; a company's
// administrator can show them, as BitLocker's recovery keys, through an SSO session's passkey, each showing in the
// audit log, never through the API. One shown is to be changed: right after a showing the panel prepares the
// library's single job bios-password-new for the computer (part 33c-4, as BitLocker's key change), which an
// administrator signs in wmanager-sign; none for equipment not enrolled, nor a computer marked lost.

// biosChange prepares a BIOS password's change for a computer from its page (an administrator, again: one not signed
// in time, or a showing before this part), for a password shown only, never for a computer marked lost.
func (s *Server) biosChange(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.biosPasswordAdmin(w, r, ses)
	if !ok {
		return
	}
	list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	i := slices.IndexFunc(list, func(pc computers.Computer) bool { return pc.ID == r.PathValue("computer") })
	if i < 0 {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if list[i].Lost != "" {
		s.fail(w, r, http.StatusConflict, "biospw.lost")
		return
	}
	b, err := records.BIOSPasswordOf(r.Context(), s.Store, ses.AccountID, c.ID, "", list[i].ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !b.Held() || b.CurrentShown.IsZero() && b.PendingShown.IsZero() {
		s.fail(w, r, http.StatusNotFound, "error.notfound") // (none shown: the page offers none)
		return
	}
	switch err := s.prepareChange(r, ses, c.ID, list[i].ID, "bios-password-new", BIOSChangeLimit); {
	case errors.Is(err, errNotInState):
		s.fail(w, r, http.StatusConflict, "biospw.notinstate")
	case errors.Is(err, statements.ErrTooMany):
		s.fail(w, r, http.StatusConflict, "jobs.toomany")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/jobs?saved=1", http.StatusSeeOther)
	}
}

// BIOSChangeLimit is bios-password-new's time limit: the agent's command waits for the server and its lock, the job
// tries for 3 minutes while the server doesn't hold the new one.
const BIOSChangeLimit = 15 * time.Minute

// BIOSPasswordPage is a record's BIOS passwords shown to one of the company's administrators: the current one and the
// pending one (its outcome not known: maybe the BIOS's).
type BIOSPasswordPage struct {
	Company accounts.Company
	Name    string // its computer's name, or its record's serial number
	Back    string // its page
	Current *ShownBIOSPassword
	Pending *ShownBIOSPassword
	// The change after the showing: prepared (a draft to sign), or why not (the computer not in the signed state, not
	// prepared now, marked lost, not enrolled)
	Prepared, NotInState, NotPrepared, Lost, NotEnrolled bool
}

// ShownBIOSPassword is one of them.
type ShownBIOSPassword struct {
	ID, Password string
}

// showComputerBIOSPassword shows an enrolled computer's (a form, POST, so a link or a prefetch never shows one).
func (s *Server) showComputerBIOSPassword(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.biosPasswordAdmin(w, r, ses)
	if !ok {
		return
	}
	list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	i := slices.IndexFunc(list, func(pc computers.Computer) bool { return pc.ID == r.PathValue("computer") })
	if i < 0 {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	s.showBIOSPassword(w, r, ses, c, "", &list[i], list[i].Name, "/c/"+c.ID+"/computer/"+list[i].ID)
}

// showRecordBIOSPassword shows a record's, by its id (the form's): equipment not enrolled too.
func (s *Server) showRecordBIOSPassword(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.biosPasswordAdmin(w, r, ses)
	if !ok {
		return
	}
	rec, found, err := records.Of(r.Context(), s.Store, ses.AccountID, c.ID, r.PostFormValue("id"), "", nil)
	switch {
	case errors.Is(err, records.ErrNotAdmin), errors.Is(err, chains.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	case errors.Is(err, records.ErrNotFound) || err == nil && !found:
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	name := rec.ComputerName
	if name == "" {
		name = rec.Serial
	}
	var pc *computers.Computer
	if rec.ComputerID != "" {
		list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if i := slices.IndexFunc(list, func(x computers.Computer) bool { return x.ID == rec.ComputerID }); i >= 0 {
			pc = &list[i]
		}
	}
	s.showBIOSPassword(w, r, ses, c, rec.ID, pc, name, "/c/"+c.ID+"/record?id="+url.QueryEscape(rec.ID))
}

// biosPasswordAdmin is the company of a showing: one of its administrators'.
func (s *Server) biosPasswordAdmin(w http.ResponseWriter, r *http.Request, ses auth.Session) (accounts.Company, bool) {
	c, ok, err := s.companyOf(r, ses)
	switch {
	case err != nil:
		s.internal(w, r, err)
		return c, false
	case !ok:
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return c, false
	case c.Role != "admin":
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return c, false
	}
	return c, true
}

// showBIOSPassword shows the record's (by its id, or its computer's, pc), the showing written to the audit log first;
// then its change is prepared for its computer.
func (s *Server) showBIOSPassword(w http.ResponseWriter, r *http.Request, ses auth.Session, c accounts.Company, recordID string,
	pc *computers.Computer, name, back string) {
	computerID := ""
	if pc != nil && recordID == "" {
		computerID = pc.ID
	}
	b, values, err := records.ShowBIOSPassword(r.Context(), s.Store, ses.AccountID, c.ID, recordID, computerID, s.Auth.Now())
	switch {
	case errors.Is(err, chains.ErrNotAdmin), errors.Is(err, chains.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	case errors.Is(err, records.ErrNoBIOSPassword):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	p := BIOSPasswordPage{Company: c, Name: name, Back: back}
	if b.CurrentID != "" {
		p.Current = &ShownBIOSPassword{ID: b.CurrentID, Password: values[b.CurrentID]}
	}
	if b.PendingID != "" {
		p.Pending = &ShownBIOSPassword{ID: b.PendingID, Password: values[b.PendingID]}
	}
	// Its change prepared at once, signed in wmanager-sign at the same sitting (decided 2026-12-19)
	switch {
	case pc == nil:
		p.NotEnrolled = true
	case pc.Lost != "":
		p.Lost = true
	default:
		switch err := s.prepareChange(r, ses, c.ID, pc.ID, "bios-password-new", BIOSChangeLimit); {
		case err == nil:
			p.Prepared = true
		case errors.Is(err, errNotInState):
			p.NotInState = true
		default:
			p.NotPrepared = true
			if !errors.Is(err, statements.ErrTooMany) {
				s.Log.Error("the BIOS password's change couldn't be prepared", "computer", pc.ID, "err", err) // shown all the same
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "biospassword", &ses, Page{Data: p})
}
