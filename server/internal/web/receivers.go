package web

import (
	"errors"
	"net/http"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/receivers"
)

// A company's event receivers (v1.3, requirement 21b; docs/server.md "Event receivers"), for its administrators: the
// webhooks that get its events, with the types each picks, and the alerts' webhooks of v1.1 (set on the alerts' page).

// ReceiversPage is the company's receivers.
type ReceiversPage struct {
	Company    accounts.Company
	Receivers  []receivers.Receiver
	Webhooks   []alerts.Webhook // the alerts' (v1.1)
	Types      []string
	Max        int
	Secret     string // a receiver's just added, shown once
	Cert       string // a syslog receiver's client certificate just made, to put on the SIEM
	HeadersSet bool   // an OpenTelemetry receiver's headers just replaced
	Formats    []string
	Now        time.Time
	WarnFrom   time.Time // a client certificate ending before it is warned of
	Error      string    // a key of the page's messages
	TestError  string    // a test's failure, as alerts.ErrorKey keeps it
	Tested     bool
	Form       struct {
		Kind, Name, URL, Address, Format, CA, Headers string
		Types                                         []string
		Cert                                          bool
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
	p.Types, p.Max, p.Formats = receivers.Types, receivers.Max, receivers.Formats
	p.Now = s.Auth.Now()
	p.WarnFrom = p.Now.Add(receivers.CertWarn)
	if p.Form.Kind == "" {
		p.Form.Kind, p.Form.Format = "webhook", "cef"
	}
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
	f := &p.Form
	f.Kind, f.Name, f.URL, f.Types = r.PostForm.Get("kind"), r.PostForm.Get("name"), r.PostForm.Get("url"), r.PostForm["types"]
	f.Address, f.Format, f.CA, f.Cert = r.PostForm.Get("address"), r.PostForm.Get("format"), r.PostForm.Get("ca"), r.PostForm.Get("cert") == "1"
	f.Headers = r.PostForm.Get("headers")
	var secret, cert string
	var err error
	switch f.Kind {
	case "syslog":
		_, cert, err = receivers.AddSyslog(r.Context(), s.Store, ses.AccountID, c.ID, f.Name, f.Address, f.Format, f.Types, f.CA, f.Cert,
			s.Auth.Now())
	case "otlp":
		var hs []receivers.Header
		if hs, err = receivers.ParseHeaders(f.Headers); err == nil {
			_, cert, err = receivers.AddOTLP(r.Context(), s.Store, ses.AccountID, c.ID, f.Name, f.URL, hs, f.Types, f.CA, f.Cert,
				s.Auth.Now())
		}
	default:
		secret, _, err = receivers.AddWebhook(r.Context(), s.Store, ses.AccountID, c.ID, f.Name, f.URL, f.Types, s.Auth.Now())
	}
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
		p = ReceiversPage{Company: c, Secret: secret, Cert: cert}
		p.Form.Types = []string{"alert", "audit", "security"}
	}
	s.showReceivers(w, r, ses, p)
}

// setHeaders replaces an OpenTelemetry receiver's headers (a key changed).
func (s *Server) setHeaders(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	hs, err := receivers.ParseHeaders(r.PostForm.Get("headers"))
	if err == nil {
		err = receivers.SetHeaders(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("receiver"), hs)
	}
	p := ReceiversPage{Company: c}
	p.Form.Types = []string{"alert", "audit", "security"}
	var bad *receivers.BadError
	switch {
	case errors.As(err, &bad):
		p.Error = "receivers.bad." + bad.Field
	case errors.Is(err, receivers.ErrNotAdmin):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	case errors.Is(err, receivers.ErrNone):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	default:
		p.HeadersSet = true
	}
	s.showReceivers(w, r, ses, p)
}

// renewCert makes a syslog receiver's client certificate anew, and shows it.
func (s *Server) renewCert(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	cert, err := receivers.RenewCert(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("receiver"), s.Auth.Now())
	switch {
	case errors.Is(err, receivers.ErrNotAdmin):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, receivers.ErrNone):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		s.internal(w, r, err)
	default:
		p := ReceiversPage{Company: c, Cert: cert}
		p.Form.Types = []string{"alert", "audit", "security"}
		s.showReceivers(w, r, ses, p)
	}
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
