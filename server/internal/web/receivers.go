package web

import (
	"errors"
	"net/http"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/receivers"
)

// A company's event receivers (v1.3, requirement 21b; docs/server.md "Event receivers"), for its administrators: the
// webhooks that get its events, with the types each picks, and the alerts' webhooks of v1.1 (set on the alerts' page).

// ReceiversPage is the company's receivers.
type ReceiversPage struct {
	Company   accounts.Company
	Receivers []receivers.Receiver
	Webhooks  []alerts.Webhook // the alerts' (v1.1)
	Types     []string
	Max       int
	Secret    string // a receiver's just added, shown once
	Error     string // a key of the page's messages
	TestError string // a test's failure, as alerts.ErrorKey keeps it
	Tested    bool
	Form      struct {
		Name, URL string
		Types     []string
	}
}

func (s *Server) receiversPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	p := ReceiversPage{Company: c, Tested: r.URL.Query().Get("tested") == "1"}
	p.Form.Types = []string{"alert", "audit", "security"}
	s.showReceivers(w, r, ses, p)
}

func (s *Server) showReceivers(w http.ResponseWriter, r *http.Request, ses auth.Session, p ReceiversPage) {
	var err error
	if p.Receivers, err = receivers.List(r.Context(), s.Store, ses.AccountID, p.Company.ID); errors.Is(err, receivers.ErrNotAdmin) {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	} else if err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Webhooks, err = alerts.Webhooks(r.Context(), s.Store, ses.AccountID, p.Company.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	p.Types, p.Max = receivers.Types, receivers.Max
	status := http.StatusOK
	if p.Error != "" {
		status = http.StatusBadRequest
	}
	s.render(w, r, status, "receivers", &ses, Page{Data: p, NoLang: p.Secret != ""})
}

func (s *Server) addReceiver(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	p := ReceiversPage{Company: c}
	p.Form.Name, p.Form.URL, p.Form.Types = r.PostForm.Get("name"), r.PostForm.Get("url"), r.PostForm["types"]
	secret, _, err := receivers.AddWebhook(r.Context(), s.Store, ses.AccountID, c.ID, p.Form.Name, p.Form.URL, p.Form.Types, s.Auth.Now())
	var bad *receivers.BadError
	switch {
	case errors.As(err, &bad):
		p.Error = "receivers.bad." + bad.Field
	case errors.Is(err, receivers.ErrExists):
		p.Error = "receivers.exists"
	case errors.Is(err, receivers.ErrTooMany):
		p.Error = "receivers.toomany"
	case errors.Is(err, receivers.ErrNotAdmin):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	default:
		p = ReceiversPage{Company: c, Secret: secret}
		p.Form.Types = []string{"alert", "audit", "security"}
	}
	s.showReceivers(w, r, ses, p)
}

func (s *Server) removeReceiver(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	switch err := receivers.Remove(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("receiver")); {
	case errors.Is(err, receivers.ErrNotAdmin):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, receivers.ErrNone):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/receivers", http.StatusSeeOther)
	}
}

func (s *Server) testReceiver(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if s.Receivers == nil {
		s.fail(w, r, http.StatusServiceUnavailable, "error.internal")
		return
	}
	err := s.Receivers.SendTest(r.Context(), ses.AccountID, c.ID, r.PathValue("receiver"))
	var failed *receivers.PostError
	switch {
	case errors.Is(err, receivers.ErrNotAdmin):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, receivers.ErrNone):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case errors.Is(err, receivers.ErrTestTooSoon) || errors.As(err, &failed):
		// (the detail in the server's log only)
		if failed != nil && s.Log != nil {
			s.Log.Warn("a receiver's test", "company", c.ID, "err", err)
		}
		p := ReceiversPage{Company: c, TestError: alerts.ErrorKey(err)}
		p.Form.Types = []string{"alert", "audit", "security"}
		s.showReceivers(w, r, ses, p)
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/receivers?tested=1", http.StatusSeeOther)
	}
}
