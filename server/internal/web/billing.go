package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/billing"
)

// The reports for billing (v1.3, requirement 36): a company's months for its administrators, with the computers
// counted; every company's month for the owner of the server, its counts only.

// BillingPage is a company's months, and one of them with its computers.
type BillingPage struct {
	Company   accounts.Company
	Month     time.Time
	Lines     []billing.Line // the months, newest first
	Line      *billing.Line  // the month shown (nil: nothing counted in it)
	Computers []billing.SeenComputer
}

// AdminBillingPage is every company's counts of a month.
type AdminBillingPage struct {
	Month, Prev, Next time.Time
	Lines             []billing.Line
}

// monthOf is the month of the page's address (?month=2026-12), else the current one.
func (s *Server) monthOf(r *http.Request) time.Time {
	if m, err := time.Parse("2006-01", r.URL.Query().Get("month")); err == nil && m.Year() >= 2000 && m.Year() <= 2100 {
		return m
	}
	return billing.Month(s.Auth.Now())
}

func (s *Server) billingPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	month := s.monthOf(r)
	lines, pcs, err := billing.Company(r.Context(), s.Store, ses.AccountID, c.ID, month)
	if errors.Is(err, billing.ErrNotAdmin) {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	} else if err != nil {
		s.internal(w, r, err)
		return
	}
	p := BillingPage{Company: c, Month: month, Lines: lines, Computers: pcs}
	for i := range lines {
		if lines[i].Month.Equal(month) {
			p.Line = &lines[i]
		}
	}
	s.render(w, r, http.StatusOK, "billing", &ses, Page{Data: p})
}

// billingCSV is a company's month: a line per computer counted.
func (s *Server) billingCSV(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	month := s.monthOf(r)
	_, pcs, err := billing.Company(r.Context(), s.Store, ses.AccountID, c.ID, month)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	lang := s.language(w, r)
	rows := [][]string{{translate(lang, "company.computer"), translate(lang, "company.computerid"), translate(lang, "billing.first")}}
	for _, pc := range pcs {
		rows = append(rows, []string{pc.Name, pc.ID, pc.First.UTC().Format("2006-01-02 15:04 UTC")})
	}
	csvSend(w, "billing-"+month.Format("2006-01")+".csv", csvWrite(rows))
}

func (s *Server) adminBillingPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	month := s.monthOf(r)
	lines, err := billing.All(r.Context(), s.Store, ses.AccountID, month)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "admin_billing", &ses, Page{Data: AdminBillingPage{Month: month, Prev: month.AddDate(0, -1, 0),
		Next: month.AddDate(0, 1, 0), Lines: lines}})
}

// adminBillingCSV is every company's counts of a month: a line each.
func (s *Server) adminBillingCSV(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	month := s.monthOf(r)
	lines, err := billing.All(r.Context(), s.Store, ses.AccountID, month)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	lang := s.language(w, r)
	rows := [][]string{{translate(lang, "billing.company"), translate(lang, "billing.computers"), translate(lang, "billing.jobs"),
		translate(lang, "billing.runsok"), translate(lang, "billing.runsfailed"), translate(lang, "billing.runsstopped"),
		translate(lang, "billing.actions"), translate(lang, "billing.byaction")}}
	for _, l := range lines {
		var by []string
		for _, a := range l.Actions() {
			by = append(by, a+": "+strconv.FormatInt(l.Get(billing.ActionPrefix+a), 10))
		}
		n := func(k string) string { return strconv.FormatInt(l.Get(k), 10) }
		rows = append(rows, []string{l.Company, n(billing.Computers), n(billing.Jobs), n(billing.JobRunsOK), n(billing.JobRunsFailed),
			n(billing.JobRunsStopped), strconv.FormatInt(l.ActionRuns(), 10), strings.Join(by, "; ")})
	}
	csvSend(w, "billing-"+month.Format("2006-01")+".csv", csvWrite(rows))
}

// adminBillingComputers is every company's computers counted in a month: a line each, with its company's name.
func (s *Server) adminBillingComputers(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	month := s.monthOf(r)
	pcs, err := billing.AllComputers(r.Context(), s.Store, ses.AccountID, month)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	lang := s.language(w, r)
	rows := [][]string{{translate(lang, "billing.company"), translate(lang, "company.computer"), translate(lang, "company.computerid"),
		translate(lang, "billing.first")}}
	for _, pc := range pcs {
		rows = append(rows, []string{pc.Company, pc.Name, pc.ID, pc.First.UTC().Format("2006-01-02 15:04 UTC")})
	}
	csvSend(w, "billing-"+month.Format("2006-01")+"-computers.csv", csvWrite(rows))
}
