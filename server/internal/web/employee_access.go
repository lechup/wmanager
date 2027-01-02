package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/activity"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
)

// The employee's own statistics (v1.5, part 44d; docs/server.md, "Statistics of the computers' use"; decided
// 2026-12-31): an administrator invites an employee from their form, by the e-mail on the list (sent by the server's
// e-mail when it has one, else the link shown once, for the administrator to pass on); its link's page, signed in as
// the account of that e-mail, binds the employee to it; the account then sees their own statistics in the company,
// from all its computers, and exports them, each an entry in the company's audit log as an administrator's view is.

// Mailer sends an e-mail (mail.Server's Send): the employees' invitations.
type Mailer interface {
	Send(ctx context.Context, to []string, subject, body string, now time.Time) error
}

// inviteCookie keeps an invitation's token opened while signed out, for the home page to lead back to it once signed
// in (the session's cookie isn't sent to a page opened from an e-mail: SameSite=Strict).
const inviteCookie = "wm_invite"

// InviteInfo is how an employee's invitation stands on their form: who sees their statistics, an invitation waiting,
// and an invitation just made (its link, shown once, when not sent by e-mail; Mailed, the e-mail it went to).
type InviteInfo struct {
	Access    records.Access
	Link      string
	Mailed    string
	MailError bool // sending it failed: the link shown instead
	Error     string
}

// InvitePage is an invitation's page: the invitation (nil: not good), and who is signed in (their e-mail).
type InvitePage struct {
	Invitation *records.Invitation
	Token      string
	SignedIn   string
	Error      string
	CanPasskey bool // the panel knows its address, which a passkey alone needs (v1.5, part 44d-2)
}

// inviteOf is how an employee's invitation stands, for their form (nil for a new one).
func (s *Server) inviteOf(r *http.Request, ses auth.Session, c accounts.Company, e records.Employee) (*InviteInfo, error) {
	if e.ID == "" {
		return nil, nil
	}
	a, err := records.AccessOf(r.Context(), s.Store, ses.AccountID, c.ID, e.ID, s.Auth.Now())
	if err != nil {
		return nil, err
	}
	return &InviteInfo{Access: a}, nil
}

// inviteEmployee is POST /c/{company}/employee/{employee}/invite: an invitation made, sent or shown.
func (s *Server) inviteEmployee(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	now := s.Auth.Now()
	tok, email, err := records.InviteEmployee(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("employee"), now)
	if errors.Is(err, records.ErrNoEmail) {
		s.showEmployeeWith(w, r, ses, nil, nil, nil, nil, nil, nil, &InviteInfo{Error: "invite.noemail"})
		return
	}
	if s.refusal(w, r, err) {
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	base := strings.TrimSuffix(s.PublicURL, "/")
	if base == "" {
		base = "https://" + r.Host
	}
	link := base + "/invite/" + tok
	info := &InviteInfo{}
	if s.Mail != nil {
		lang := s.language(w, r)
		subject := translate(lang, "invite.mail.subject", c.Name)
		body := translate(lang, "invite.mail.body", c.Name, link, now.Add(records.InvitationValid).UTC().Format("2006-01-02 15:04 UTC"))
		if err := s.Mail.Send(r.Context(), []string{email}, subject, body, now); err != nil {
			s.Log.Warn("an employee's invitation not sent", "company", c.ID, "error", err)
			info.Link, info.MailError = link, true
		} else {
			info.Mailed = email
		}
	} else {
		info.Link = link
	}
	s.showEmployeeWith(w, r, ses, nil, nil, nil, nil, nil, nil, info)
}

// invitePage is GET /invite/{token}: the invitation, and what its taking needs (to sign in as its e-mail).
func (s *Server) invitePage(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	_, rpErr := s.rp()
	p := InvitePage{Token: tok, CanPasskey: rpErr == nil}
	i, err := records.InvitationOf(r.Context(), s.Store, tok, s.Auth.Now())
	if err != nil && !errors.Is(err, records.ErrNoInvitation) {
		s.internal(w, r, err)
		return
	}
	status := http.StatusOK
	if err == nil {
		p.Invitation = &i
	} else {
		status = http.StatusNotFound
	}
	ses, serr := s.Auth.Lookup(r.Context(), token(r))
	if serr == nil && ses.Full {
		p.SignedIn = ses.Email
		if p.Invitation != nil && p.Invitation.Email == ses.Email { // its account here: the home page has no more to lead back to
			http.SetCookie(w, &http.Cookie{Name: inviteCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		}
		s.render(w, r, status, "invite", &ses, Page{Data: p})
		return
	}
	if p.Invitation != nil { // signed out: the home page leads back here once signed in
		http.SetCookie(w, &http.Cookie{Name: inviteCookie, Value: tok, Path: "/", MaxAge: 3600, HttpOnly: true, Secure: true,
			SameSite: http.SameSiteLaxMode})
	}
	s.render(w, r, status, "invite", nil, Page{Data: p})
}

// takeInvite is POST /invite/{token}: the employee bound to the account signed in, of the invitation's e-mail.
func (s *Server) takeInvite(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	tok := r.PathValue("token")
	i, err := records.TakeInvitation(r.Context(), s.Store, tok, auth.Opener{AccountID: ses.AccountID, SSO: ses.SSO, SecondFactor: ses.SecondFactor}, s.Auth.Now())
	http.SetCookie(w, &http.Cookie{Name: inviteCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	switch {
	case errors.Is(err, records.ErrNoInvitation):
		s.render(w, r, http.StatusNotFound, "invite", &ses, Page{Data: InvitePage{Token: tok}})
		return
	case errors.Is(err, records.ErrOtherAccount), errors.Is(err, records.ErrBoundOther), errors.Is(err, records.ErrSSORequired):
		p := InvitePage{Token: tok, Error: "invite.other"}
		if errors.Is(err, records.ErrBoundOther) {
			p.Error = "invite.boundother"
		} else if errors.Is(err, records.ErrSSORequired) {
			p.Error = "invite.ssorequired"
		}
		if inv, ierr := records.InvitationOf(r.Context(), s.Store, tok, s.Auth.Now()); ierr == nil {
			p.Invitation = &inv
		}
		p.SignedIn = ses.Email
		s.render(w, r, http.StatusConflict, "invite", &ses, Page{Data: p})
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/c/"+i.CompanyID+"/statistics/me", http.StatusSeeOther)
}

// ownStatistics is the bound employee's own page's or export's: the employee, the period, their computers (all the
// company's they have days on, the removed ones' too); ok false, written, for an account bound to none (or one who
// left).
func (s *Server) ownStatistics(w http.ResponseWriter, r *http.Request, ses auth.Session) (PersonStatisticsPage, bool) {
	companyID := r.PathValue("company")
	id, name, company, err := records.BoundEmployee(r.Context(), s.Store, ses.AccountID, companyID)
	if errors.Is(err, records.ErrNotFound) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return PersonStatisticsPage{}, false
	}
	if err != nil {
		s.internal(w, r, err)
		return PersonStatisticsPage{}, false
	}
	p := PersonStatisticsPage{Company: accounts.Company{ID: companyID, Name: company}, Employee: id, Name: name, Own: true, Ref: "me"}
	var ok bool
	if p.Period, p.Oldest, ok = s.statisticsPeriod(w, r); !ok {
		return p, false
	}
	named, err := activity.NamedComputersOf(r.Context(), s.Store, companyID, id)
	if err != nil {
		s.internal(w, r, err)
		return p, false
	}
	for _, n := range named {
		p.Computers = append(p.Computers, computers.Computer{ID: n.ID, Name: n.Name})
	}
	if p.Period.Computer != "" && !hasComputer(p.Computers, p.Period.Computer) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return p, false
	}
	return p, true
}

// ownStatisticsPage is GET /c/{company}/statistics/me.
func (s *Server) ownStatisticsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.ownStatistics(w, r, ses)
	if !ok {
		return
	}
	// The company's notice, as its computers have it (v1.5, part 44e-4), read before the view's entry (a page that
	// fails after it would log a view not given): a state this server can't read shows none
	if a, err := statements.NewestActivity(r.Context(), s.Store, p.Company.ID); errors.Is(err, statements.ErrUnreadable) {
		s.Log.Warn("the statistics' notice not shown: the newest state unreadable here", "company", p.Company.ID, "error", err)
	} else if err != nil {
		s.internal(w, r, err)
		return
	} else {
		p.Notice = ownNotice(a, s.language(w, r))
	}
	v, err := activity.ViewOwn(r.Context(), s.Store, ses.AccountID, p.Company.ID, p.Employee, p.Period)
	if errors.Is(err, activity.ErrNoDays) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Name, p.EmployeeID, p.Days, p.Totals = v.Name, v.EmployeeID, v.Days, v.Totals
	p.Hours = hourBars(p.Totals.HoursMs)
	s.render(w, r, http.StatusOK, "statistics_person", &ses, Page{Data: p})
}

// ownStatisticsExport is GET /c/{company}/statistics/export/me (not HEAD: an entry with nothing given).
func (s *Server) ownStatisticsExport(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if r.Method == http.MethodHead {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	p, ok := s.ownStatistics(w, r, ses)
	if !ok {
		return
	}
	v, err := activity.ExportOwn(r.Context(), s.Store, ses.AccountID, p.Company.ID, p.Employee, p.Period)
	if errors.Is(err, activity.ErrNoDays) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.sendStatistics(w, v, p)
}

// hasComputer says whether a computer is one of those.
func hasComputer(list []computers.Computer, id string) bool {
	for _, pc := range list {
		if pc.ID == id {
			return true
		}
	}
	return false
}
