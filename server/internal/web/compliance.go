package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/compliance"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
)

// The compliance report in the panel (v1.2, requirement 14): each computer's checks and each check's counts, of
// the computers a person may see the data of (an administrator: all), now; the company's settings, which its
// administrators set.

// CompliancePage is the company's compliance report.
type CompliancePage struct {
	Company  accounts.Company
	IsAdmin  bool
	Report   compliance.Report
	Checks   []string            // every check, for the settings
	Settings compliance.Settings // the settings shown in the form (as typed, after an error)
	Saved    bool
	Error    string
	History  []compliance.Stored // the monthly reports kept (an administrator's page)
}

func (s *Server) compliancePage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showCompliance(w, r, ses, CompliancePage{Saved: r.URL.Query().Get("saved") == "1"})
}

// complianceScope is the computers a person may see the data of as they are now (nil for an administrator's: all),
// and their names.
func (s *Server) complianceScope(r *http.Request, ses auth.Session, companyID string) ([]string, error) {
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, companyID)
	if err != nil || sc.All {
		return nil, err
	}
	list, err := computers.List(r.Context(), s.Store, ses.AccountID, companyID)
	if err != nil {
		return nil, err
	}
	scope := []string{}
	for _, pc := range list {
		if sc.May(statements.RightData, pc.ID) {
			scope = append(scope, pc.ID)
		}
	}
	return scope, nil
}

func (s *Server) showCompliance(w http.ResponseWriter, r *http.Request, ses auth.Session, p CompliancePage) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	p.Company, p.IsAdmin, p.Checks = c, c.Role == "admin", compliance.Checks
	scope, err := s.complianceScope(r, ses, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Report, err = compliance.Of(r.Context(), s.Store, ses.AccountID, c.ID, scope, s.Auth.Now()); err != nil {
		s.internal(w, r, err)
		return
	}
	if p.IsAdmin {
		if p.History, err = compliance.Reports(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	status := http.StatusOK
	if p.Error != "" {
		status = http.StatusBadRequest
		p.Settings.SetAt = p.Report.Settings.SetAt // the form as typed, when the kept ones were set
	} else {
		p.Settings = p.Report.Settings
	}
	s.render(w, r, status, "compliance", &ses, Page{Data: p})
}

// complianceFile gives the report as a file, CSV or PDF, in the panel's language: of the computers a person may see
// the data of, as the page.
func (s *Server) complianceFile(kind string) func(http.ResponseWriter, *http.Request, auth.Session) {
	return func(w http.ResponseWriter, r *http.Request, ses auth.Session) {
		c, ok, err := s.companyOf(r, ses)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if !ok {
			s.fail(w, r, http.StatusNotFound, "error.notfound")
			return
		}
		scope, err := s.complianceScope(r, ses, c.ID)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		report, err := compliance.Of(r.Context(), s.Store, ses.AccountID, c.ID, scope, s.Auth.Now())
		if err != nil {
			s.internal(w, r, err)
			return
		}
		lang := s.language(w, r)
		name := "compliance-" + report.At.UTC().Format("2006-01-02")
		var body []byte
		switch kind {
		case "csv":
			body = ComplianceCSV(lang, report)
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		default:
			if body, err = CompliancePDF(lang, c.Name, report); err != nil {
				s.internal(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/pdf")
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+"."+kind+`"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(body)
	}
}

// ComplianceFiles is the report as PDF and CSV, for the monthly report (compliance.Monthly).
func ComplianceFiles(lang, company string, r compliance.Report) (pdf, csv []byte, err error) {
	pdf, err = CompliancePDF(lang, company, r)
	return pdf, ComplianceCSV(lang, r), err
}

// monthlyFile gives a monthly report kept, PDF or CSV ({month}: 2026-12), to one of the company's administrators.
func (s *Server) monthlyFile(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	file := r.PathValue("file")
	name, kind, _ := strings.Cut(file, ".")
	of, err := time.Parse("2006-01", name)
	if err != nil || kind != "pdf" && kind != "csv" {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	body, err := compliance.ReportFile(r.Context(), s.Store, ses.AccountID, c.ID, of, kind)
	switch {
	case errors.Is(err, compliance.ErrNotAdmin), errors.Is(err, compliance.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	case errors.Is(err, compliance.ErrNoReport):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	if kind == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/pdf")
	}
	w.Header().Set("Content-Disposition", `attachment; filename="compliance-`+name+"."+kind+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(body)
}

// saveCompliance keeps the company's compliance settings, as one of its administrators asks.
func (s *Server) saveCompliance(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	number := func(name string) int {
		n, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get(name)))
		if err != nil {
			return -1 // out of every range: the error below
		}
		return n
	}
	set := compliance.Settings{Checks: r.PostForm["checks"], SignatureDays: number("signature_days"), UpdateDays: number("update_days"),
		ContactDays: number("contact_days"), Admins: strings.FieldsFunc(r.PostForm.Get("admins"), func(r rune) bool { return r == '\n' || r == '\r' }),
		Win10ESU: r.PostForm.Get("win10_esu") == "on", Monthly: r.PostForm.Get("monthly") == "on"}
	if set.Checks == nil {
		set.Checks = []string{}
	}
	// The monthly report turned on goes to the alerts' addresses for as long as it is on, outlasting a provider taken
	// over: in a session from SSO it wants a passkey checked; the other settings, and turning it off, don't (decided
	// 2026-12-29)
	if chk := set; ses.SSO != "" && set.Monthly && chk.Check() == nil { // (settings refused change nothing)
		kept, err := compliance.SettingsOf(r.Context(), s.Store, ses.AccountID, c.ID)
		if err != nil && !errors.Is(err, compliance.ErrNotAdmin) && !errors.Is(err, compliance.ErrNotMember) {
			s.internal(w, r, err)
			return
		}
		if err == nil && !kept.Monthly && !s.steppedUp(w, r, ses) {
			return
		}
	}
	switch err := compliance.SetSettings(r.Context(), s.Store, ses.AccountID, c.ID, set, s.Auth.Now()); {
	case errors.Is(err, compliance.ErrNotAdmin), errors.Is(err, compliance.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, compliance.ErrBadSettings):
		s.showCompliance(w, r, ses, CompliancePage{Settings: set, Error: "compliance.bad"})
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/compliance?saved=1#settings", http.StatusSeeOther)
	}
}

// ResultText is a check's result in words, in a language of the panel ("" for an ok with nothing to say).
func ResultText(lang string, res compliance.Result) string {
	if res.Reason == "" {
		return ""
	}
	key := "compliance.r." + res.Check + "." + res.Reason
	if res.Reason == "noreport" || res.Reason == "notread" {
		key = "compliance.r." + res.Reason
	}
	args := make([]any, len(res.Args))
	for i, a := range res.Args {
		args[i] = a
	}
	return translate(lang, key, args...)
}
