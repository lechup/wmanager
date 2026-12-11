package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The retention of a company's data (v1.3, requirement 26a): its periods for its administrators, within the limits the
// owner of the server sets on a page of the owner's.

// RetentionPage is a company's periods, and the form's values after a refusal; and its audit log's period, signed in
// its state (26b): the next state's draft, to set it in (nil when the draft can't be read).
type RetentionPage struct {
	Company    accounts.Company
	Settings   retention.Settings
	Values     map[retention.Kind]int
	Saved      bool
	Bad        retention.Kind // the kind refused
	Next       *statements.Next
	AuditSaved bool
	AuditFlash *Flash
}

// AdminRetentionPage is the owner's limits and the server's audit log's period, and the form's values after a refusal.
type AdminRetentionPage struct {
	Rules    []retention.Rule
	Limits   retention.Limits
	LokiKeep int
	Saved    bool
	Bad      retention.Kind
}

// formDays is a number of days of the form (-1: none, or not a number).
func formDays(r *http.Request, name string) int {
	n, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get(name)))
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// formKeep is an audit log's period of the form: 0 when left empty (kept whole), -1 when not a number.
func formKeep(r *http.Request, name string) int {
	if strings.TrimSpace(r.PostForm.Get(name)) == "" {
		return 0
	}
	return formDays(r, name)
}

func (s *Server) retentionPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	s.showRetention(w, r, ses, RetentionPage{Company: c, Saved: r.URL.Query().Get("saved") == "1",
		AuditSaved: r.URL.Query().Get("audit") == "1"})
}

func (s *Server) showRetention(w http.ResponseWriter, r *http.Request, ses auth.Session, p RetentionPage) {
	set, err := retention.Company(r.Context(), s.Store, ses.AccountID, p.Company.ID, s.LokiKeep)
	if errors.Is(err, retention.ErrNotAdmin) {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	} else if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Settings = set
	switch n, err := statements.NextState(r.Context(), s.Store, ses.AccountID, p.Company.ID, s.draftDefaults()); {
	case errors.Is(err, statements.ErrUnreadable): // the state's page says why
	case err != nil:
		s.internal(w, r, err)
		return
	default:
		p.Next = &n
	}
	values := map[retention.Kind]int{}
	for _, per := range set.Periods {
		values[per.Kind] = per.Days
		if v, ok := p.Values[per.Kind]; ok {
			values[per.Kind] = v
		}
	}
	p.Values = values
	status := http.StatusOK
	if p.Bad != "" {
		status = http.StatusBadRequest
	} else if p.AuditFlash != nil {
		status = p.AuditFlash.status()
	}
	s.render(w, r, status, "retention", &ses, Page{Data: p})
}

// saveAuditKeep sets the audit log's period in the next state's draft (v1.3, requirement 26b): empty keeps it whole,
// else 730 days or more; a period only once every computer's agent takes a state with it (verify.AuditKeepLevel).
func (s *Server) saveAuditKeep(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	show := func(f *Flash) { s.showRetention(w, r, ses, RetentionPage{Company: c, AuditFlash: f}) }
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	keep := formKeep(r, "audit_keep")
	if keep != 0 && (keep < verify.MinAuditKeep || keep > verify.MaxAuditKeep) {
		show(&Flash{Key: "retention.auditbad", Status: http.StatusBadRequest})
		return
	}
	if keep != 0 {
		if n, ok := s.nextOf(w, r, ses, c); !ok {
			return
		} else if n.OldAudit > 0 {
			show(&Flash{Key: "retention.auditrefused", Status: http.StatusConflict})
			return
		}
	}
	s.editNext(w, r, ses, "/retention?audit=1", show, func(d *verify.StateDraft) error {
		d.AuditKeep = keep
		return nil
	})
}

func (s *Server) saveRetention(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	// The kinds the form has: Loki's only without the company's own Loki (the page has no field for it then)
	chosen := map[retention.Kind]int{}
	for _, rule := range retention.KindsOf(s.LokiKeep) {
		if _, ok := r.PostForm[string(rule.Kind)]; ok {
			chosen[rule.Kind] = formDays(r, string(rule.Kind))
		}
	}
	var bad *retention.BadError
	switch err := retention.SetPeriods(r.Context(), s.Store, ses.AccountID, c.ID, chosen, s.LokiKeep, s.Auth.Now()); {
	case errors.Is(err, retention.ErrNotAdmin):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.As(err, &bad):
		s.showRetention(w, r, ses, RetentionPage{Company: c, Values: chosen, Bad: bad.Kind})
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/retention?saved=1", http.StatusSeeOther)
	}
}

func (s *Server) adminRetentionPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	lim, err := retention.OwnerLimits(r.Context(), s.Store, ses.AccountID, s.LokiKeep)
	if errors.Is(err, retention.ErrNotOwner) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	} else if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "admin_retention", &ses, Page{Data: AdminRetentionPage{Rules: retention.KindsOf(s.LokiKeep),
		Limits: lim, LokiKeep: s.LokiKeep, Saved: r.URL.Query().Get("saved") == "1"}})
}

func (s *Server) saveAdminRetention(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	lim := retention.Limits{Of: map[retention.Kind]retention.Limit{}, BillingYears: formDays(r, "billing_years"),
		AuditDays: formKeep(r, "audit_days")}
	for _, rule := range retention.KindsOf(s.LokiKeep) {
		k := string(rule.Kind)
		lim.Of[rule.Kind] = retention.Limit{Least: formDays(r, "least_"+k), Most: formDays(r, "most_"+k)}
	}
	var bad *retention.BadError
	switch err := retention.SetLimits(r.Context(), s.Store, ses.AccountID, lim, s.LokiKeep, s.Auth.Now()); {
	case errors.Is(err, retention.ErrNotOwner):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case errors.As(err, &bad):
		s.render(w, r, http.StatusBadRequest, "admin_retention", &ses, Page{Data: AdminRetentionPage{Rules: retention.KindsOf(s.LokiKeep),
			Limits: lim, LokiKeep: s.LokiKeep, Bad: bad.Kind}})
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/admin/retention?saved=1", http.StatusSeeOther)
	}
}
