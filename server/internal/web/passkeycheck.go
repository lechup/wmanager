package web

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
)

// A passkey checked in a session from SSO (v1.3, requirement 20a): what would outlast a provider taken over (the
// receivers, the tokens, the Loki, the SSO connection, the installers, a person's rights, the alerts' webhooks and
// e-mail addresses, the monthly compliance report turned on) or show a secret (a BitLocker key, a diagnostics bundle)
// wants, in a session from SSO, a passkey checked within auth.PasskeyCheckFor, one the company vouched for; and the
// vouching itself.

// StepUp is the page asking for a passkey's check before what was asked.
type StepUp struct {
	Company, Next string
	HasPasskeys   bool
}

// stepUp wraps a company's handler: a session from SSO goes on only with a passkey checked in it, one the company
// vouched for; else the page that checks one, and goes back (to the same address for a GET, to its section for a
// form).
func (s *Server) stepUp(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request, ses auth.Session) {
		if s.steppedUp(w, r, ses) {
			h(w, r, ses)
		}
	}
}

// steppedUp is stepUp's check, for a handler that wants it for some of what a form changes only: true goes on (a
// session not from SSO, or one with a passkey checked); false was answered (the page that checks one, or an error).
func (s *Server) steppedUp(w http.ResponseWriter, r *http.Request, ses auth.Session) bool {
	if ses.SSO == "" {
		return true
	}
	company := r.PathValue("company")
	ok, err := s.Auth.PasskeyChecked(r.Context(), token(r), company)
	if err != nil {
		s.internal(w, r, err)
		return false
	}
	if ok {
		return true
	}
	next := r.URL.EscapedPath()
	if r.Method != http.MethodGet {
		next = sectionOf(r.URL.Path)
	} else if r.URL.RawQuery != "" {
		next += "?" + r.URL.RawQuery
	}
	has := false
	if rp, err := s.rp(); err == nil { // no public address: no passkeys (nor SSO's sign-in)
		if has, err = s.Auth.HasPasskeys(r.Context(), rp, token(r)); err != nil {
			s.internal(w, r, err)
			return false
		}
	}
	s.render(w, r, http.StatusForbidden, "stepup", &ses, Page{Data: StepUp{Company: company, Next: next, HasPasskeys: has}})
	return false
}

// sectionOf is the page of a form checked (its address the form's): a computer's, a member's, a section's of its own,
// or the company's (an enrollment token's, an installer's, the Loki's, a member's "End sessions").
func sectionOf(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 || parts[0] != "c" {
		return "/"
	}
	base := "/c/" + parts[1]
	switch {
	case len(parts) == 5 && parts[2] == "member" && parts[4] == "end-sessions": // the member list's form
		return base
	case len(parts) >= 4 && (parts[2] == "computer" || parts[2] == "member"):
		return base + "/" + parts[2] + "/" + parts[3]
	case len(parts) >= 3 && slices.Contains([]string{"receivers", "tokens", "sso", "alerts", "compliance", "passkeys", "export"}, parts[2]):
		return base + "/" + parts[2]
	case len(parts) >= 3 && parts[2] == "record": // a record's form (its BIOS password): the records' list
		return base + "/records"
	}
	return base
}

// localPath says whether a path is one of the panel's (no other site's: a check goes back only there). A browser
// reads a backslash as a slash and leaves tabs and line breaks out, so "/\\evil" or "/\t/evil" would be another
// site's: none of them passes.
func localPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "\\") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return false
		}
	}
	return true
}

func (s *Server) passkeyCheckBegin(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	rp, err := s.rp()
	if err == nil {
		var opts []byte
		if opts, err = s.Auth.BeginPasskeyCheck(r.Context(), rp, token(r)); err == nil {
			jsonOut(w, http.StatusOK, opts)
			return
		}
	}
	s.jsonFail(w, r, err)
}

func (s *Server) passkeyCheckFinish(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	body, err := readJSON(r)
	rp, err2 := s.rp()
	if err == nil {
		err = err2
	}
	if err == nil {
		err = s.Auth.FinishPasskeyCheck(r.Context(), rp, s.clientAddr(r), token(r), body)
	}
	if err != nil {
		s.jsonFail(w, r, err)
		return
	}
	next := r.URL.Query().Get("next")
	if !localPath(next) {
		next = "/"
	}
	out, _ := json.Marshal(map[string]string{"redirect": next})
	jsonOut(w, http.StatusOK, out)
}

// VouchPage is the passkeys waiting for a company's vouching ("" the owner's team).
type VouchPage struct {
	Company accounts.Company
	Owner   bool
	Base    string
	Waiting []auth.Waiting
	Vouched []auth.Vouched
	Bad     string
	Done    string // "vouch", "withdraw"
}

// vouchTarget is the company of the vouching (its administrators', or the owner's, a member of it or not), or the
// owner's team: false when the answer was given.
func (s *Server) vouchTarget(w http.ResponseWriter, r *http.Request, ses auth.Session) (VouchPage, bool) {
	id := r.PathValue("company")
	if id == "" {
		if !ses.IsOwner {
			s.fail(w, r, http.StatusNotFound, "error.notfound")
			return VouchPage{}, false
		}
		return VouchPage{Owner: true, Base: "/admin/passkeys"}, true
	}
	if ses.IsOwner {
		all, err := accounts.AllCompanies(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID})
		if err != nil {
			s.internal(w, r, err)
			return VouchPage{}, false
		}
		for _, c := range all {
			if c.ID == id && c.Closed() { // (v1.3, requirement 26c: as to its members)
				s.fail(w, r, http.StatusGone, "error.companyclosed")
				return VouchPage{}, false
			}
			if c.ID == id {
				return VouchPage{Company: c, Base: "/c/" + c.ID + "/passkeys"}, true
			}
		}
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return VouchPage{}, false
	}
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return VouchPage{}, false
	}
	return VouchPage{Company: c, Base: "/c/" + c.ID + "/passkeys"}, true
}

func (s *Server) vouchPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.vouchTarget(w, r, ses)
	if !ok {
		return
	}
	if d := r.URL.Query().Get("done"); d == "vouch" || d == "withdraw" {
		p.Done = d
	}
	s.showVouch(w, r, ses, p)
}

func (s *Server) showVouch(w http.ResponseWriter, r *http.Request, ses auth.Session, p VouchPage) {
	var err error
	if p.Waiting, err = s.Auth.WaitingPasskeys(r.Context(), ses.AccountID, p.Company.ID); errors.Is(err, auth.ErrNotVoucher) {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	} else if err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Vouched, err = s.Auth.VouchedPasskeys(r.Context(), ses.AccountID, p.Company.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	status := http.StatusOK
	if p.Bad != "" {
		status = http.StatusBadRequest
	}
	s.render(w, r, status, "vouch", &ses, Page{Data: p})
}

// vouch vouches for a passkey waiting: its code, read from the person's screen, typed.
func (s *Server) vouch(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.vouchTarget(w, r, ses)
	if !ok {
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(r.PostFormValue("passkey"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	err = s.Auth.Vouch(r.Context(), ses.AccountID, p.Company.ID, id, r.PostFormValue("code"))
	switch {
	case errors.Is(err, auth.ErrVouchCode):
		p.Bad = "code"
		s.showVouch(w, r, ses, p)
	case errors.Is(err, auth.ErrNoPasskey):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case errors.Is(err, auth.ErrNotVoucher):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, p.Base+"?done=vouch", http.StatusSeeOther)
	}
}

// withdraw withdraws the vouching for a passkey (a key lost, a person gone).
func (s *Server) withdraw(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.vouchTarget(w, r, ses)
	if !ok {
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(r.PostFormValue("passkey"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	err = s.Auth.Withdraw(r.Context(), ses.AccountID, p.Company.ID, id)
	switch {
	case errors.Is(err, auth.ErrNoPasskey):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case errors.Is(err, auth.ErrNotVoucher):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, p.Base+"?done=withdraw", http.StatusSeeOther)
	}
}

// passkeyRemove removes a passkey of the account: in a session from SSO, one vouched for wants a passkey vouched for
// checked first (auth.ErrNotChecked).
func (s *Server) passkeyRemove(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	id, err := base64.RawURLEncoding.DecodeString(r.PostFormValue("id"))
	if err != nil {
		http.Redirect(w, r, "/account", http.StatusSeeOther) // not one of its ids
		return
	}
	err = s.Auth.RemovePasskey(r.Context(), token(r), id)
	if errors.Is(err, auth.ErrNotChecked) {
		s.render(w, r, http.StatusForbidden, "stepup", &ses, Page{Data: StepUp{Next: "/account", HasPasskeys: true}})
		return
	}
	if errors.Is(err, auth.ErrLastPasskey) {
		s.accountPage(w, r, ses, AccountPage{KeyError: "account.lastpasskey"}, http.StatusConflict)
		return
	}
	if err != nil && !errors.Is(err, auth.ErrNoSuchKey) {
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// End sessions (v1.3, requirement 20a): an account's sessions and wmanager-sign tokens ended at once, by the account
// itself (its own page), an administrator of a company it is a member of (the company's member list, their passkey
// checked when signed in through SSO), or the server's owner (the server's page).

// endMySessions ends every session of the signed-in account, this one too.
func (s *Server) endMySessions(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if _, err := s.Auth.EndSessions(r.Context(), ses.AccountID, ses.AccountID, ""); err != nil {
		s.internal(w, r, err)
		return
	}
	s.clearCookie(w)
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}

// endMemberSessions ends a member's sessions, for an administrator of the company.
func (s *Server) endMemberSessions(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	_, err := s.Auth.EndSessions(r.Context(), ses.AccountID, r.PathValue("account"), c.ID)
	switch {
	case errors.Is(err, auth.ErrNotYours):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		s.internal(w, r, err)
	case r.PathValue("account") == ses.AccountID:
		s.clearCookie(w)
		http.Redirect(w, r, "/signin", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"?ended=1", http.StatusSeeOther)
	}
}

// endAccountSessions ends an account's sessions, for the server's owner.
func (s *Server) endAccountSessions(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	account := r.PostFormValue("account")
	_, err := s.Auth.EndSessions(r.Context(), ses.AccountID, account, "")
	switch {
	case errors.Is(err, auth.ErrNotYours):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		s.internal(w, r, err)
	case account == ses.AccountID:
		s.clearCookie(w)
		http.Redirect(w, r, "/signin", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/admin?ended=1", http.StatusSeeOther)
	}
}
