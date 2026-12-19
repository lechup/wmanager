package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/records"
)

// Each computer's own BIOS password in the panel (v1.4, part 33c-3; decided 2026-12-19, docs/v1.4.md "Drivers and
// BIOS"): on the computer's page and its equipment's record, which ones the server holds and since when; a company's
// administrator can show them, as BitLocker's recovery keys, through an SSO session's passkey, each showing in the
// audit log, never through the API. One shown is to be changed: the job that changes it comes with part 33c-4.

// BIOSPasswordPage is a record's BIOS passwords shown to one of the company's administrators: the current one and the
// pending one (its outcome not known: maybe the BIOS's).
type BIOSPasswordPage struct {
	Company accounts.Company
	Name    string // its computer's name, or its record's serial number
	Back    string // its page
	Current *ShownBIOSPassword
	Pending *ShownBIOSPassword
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
	s.showBIOSPassword(w, r, ses, c, "", list[i].ID, list[i].Name, "/c/"+c.ID+"/computer/"+list[i].ID)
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
	s.showBIOSPassword(w, r, ses, c, rec.ID, "", name, "/c/"+c.ID+"/record?id="+url.QueryEscape(rec.ID))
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

// showBIOSPassword shows the record's, the showing written to the audit log first.
func (s *Server) showBIOSPassword(w http.ResponseWriter, r *http.Request, ses auth.Session, c accounts.Company, recordID,
	computerID, name, back string) {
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
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "biospassword", &ses, Page{Data: p})
}
