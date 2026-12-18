package web

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The company's next state (stage 4a, docs/state.md): what its administrators edit, then send to wmanager-sign,
// which shows it and signs it. Its editors come part by part; this page shows it whole and sends it.

// StatePage is the next state's page.
type StatePage struct {
	Company  accounts.Company
	Next     statements.Next
	Files    []string  // the paths, sorted
	Settings []Setting // in the order the state writes them
	Secrets  []string
	Waiting  int    // drafts waiting for wmanager-sign
	Problem  string // why the draft can't be signed as it is, if it can't (a message key, or the check's words)
	Broken   string // why the newest state can't be read, when nothing else can be shown
	Sent     bool   // it was just sent
	Error    string // a message key of what just failed
	// ErrorText is the words Error's message takes ("" none)
	ErrorText string
	// MACsBehind is how many of the draft's computers have another MAC address than their newest inventories give
	// them (v1.4, part 17b: the wake action's targets; an edit, or the button, takes them)
	MACsBehind int
	// Networks says whether the draft has anything of level 5 (networks, a MAC address, the wake action), which an
	// agent before v1.4 refuses
	Networks bool
}

// Setting is one setting as the state writes it.
type Setting struct{ Name, Value string }

// draftDefaults are the release and version of the agent the server has, for a company's first draft.
func (s *Server) draftDefaults() statements.Defaults {
	r := s.serverRelease()
	return statements.Defaults{Release: r.Release, Version: r.Version}
}

func (s *Server) statePage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showState(w, r, ses, StatePage{Sent: r.URL.Query().Get("sent") == "1"})
}

func (s *Server) showState(w http.ResponseWriter, r *http.Request, ses auth.Session, p StatePage) {
	c, ok, err := s.companyOf(r, ses)
	switch {
	case err != nil:
		s.internal(w, r, err)
		return
	case !ok:
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	case c.Role != "admin":
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	p.Company = c
	p.Next, err = statements.NextState(r.Context(), s.Store, ses.AccountID, c.ID, s.draftDefaults())
	switch {
	case errors.Is(err, statements.ErrUnreadable):
		p.Broken = err.Error()
		s.render(w, r, http.StatusInternalServerError, "state", &ses, Page{Data: p})
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	d := p.Next.Draft
	p.Files, p.Secrets = slices.Sorted(maps.Keys(d.Files)), d.Secrets
	p.Networks = (&verify.State{Networks: d.Networks, Computers: d.Computers, Actions: d.Actions}).NeedsNetworksLevel()
	if p.MACsBehind, err = statements.MACsBehind(r.Context(), s.Store, ses.AccountID, c.ID, d); err != nil {
		s.internal(w, r, err)
		return
	}
	raw, _ := verify.Marshal(d.Settings)
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.ReadToken(); err == nil {
		for dec.PeekKind() != '}' {
			tok, err1 := dec.ReadToken()
			name := tok.String() // before the next read voids the token
			value, err2 := dec.ReadValue()
			if err1 != nil || err2 != nil {
				break
			}
			p.Settings = append(p.Settings, Setting{name, string(value)})
		}
	}
	if d.Maintenance != nil { // the state's own member (v1.1), shown with the settings
		if raw, err := verify.Marshal(d.Maintenance); err == nil {
			p.Settings = append(p.Settings, Setting{"maintenance", string(raw)})
		}
	}
	switch err := d.Check(); {
	case d.Release == "" || d.Version.Name == "":
		p.Problem = "state.norelease"
	case err != nil:
		p.Problem = err.Error()
	default:
		// As wmanager-sign refuses it: a person with an administrator's name or key (of the newest list kept here)
		p.Problem = peopleAdmins(d, s.adminList(r, ses, c))
	}
	drafts, err := statements.Drafts(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Waiting = len(drafts)
	status := http.StatusOK
	if p.Error != "" {
		status = http.StatusConflict
	}
	s.render(w, r, status, "state", &ses, Page{Data: p})
}

// sendState sends the next state, as the administrator saw it, to wmanager-sign.
func (s *Server) sendState(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	_, err = statements.SendNext(r.Context(), s.Store, ses.AccountID, c.ID, r.PostFormValue("seen"), s.draftDefaults())
	switch {
	case errors.Is(err, statements.ErrNotAdmin), errors.Is(err, statements.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, statements.ErrChanged):
		s.showState(w, r, ses, StatePage{Error: "state.changed"})
	case errors.Is(err, statements.ErrTooMany):
		s.showState(w, r, ses, StatePage{Error: "state.toomany"})
	case errors.Is(err, statements.ErrNoRelease), errors.Is(err, verify.ErrStatement):
		s.showState(w, r, ses, StatePage{Error: "state.cantsend"})
	case errors.Is(err, statements.ErrUnreadable):
		s.showState(w, r, ses, StatePage{})
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/state?sent=1", http.StatusSeeOther)
	}
}
