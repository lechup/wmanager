package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/sso"
)

// The sign-in through SSO (v1.3, requirement 20a): the e-mail of a domain a connection signs in, without a password,
// goes to its provider (each connection has its own link too); the provider sends the browser back to
// SSOCallbackPath. The panel's session cookie is SameSite=Strict, so the sign-in under way is the server's, bound to
// the browser by a cookie of its own (SameSite=Lax: it comes back with the provider's redirect), and the session made
// at the callback is followed by a page of the panel's own (a redirect from the provider's site would leave the new
// Strict cookie out of the next request). The panel's CSP (form-action 'self') refuses a form's redirect to another
// site, so the way to the provider is a page that goes there.

// SSOCookie binds a sign-in under way to its browser: the state the provider sends back.
const SSOCookie = "__Host-wmanager-sso"

// SAMLCookie binds a SAML sign-in under way to its browser (v1.3, requirement 20b): the provider posts its answer
// back from its own site, and a cross-site POST carries only a SameSite=None cookie. It holds no more than the state,
// which the answer must name as its RelayState and its request answer.
const SAMLCookie = "__Host-wmanager-saml"

// SSOGo is the page that sends the browser to the provider, or on into the panel.
type SSOGo struct {
	URL string
}

func (s *Server) ssoRedirect() string {
	if base := strings.TrimSuffix(s.PublicURL, "/"); base != "" {
		return base + SSOCallbackPath
	}
	return ""
}

// ssoSignInError is the sign-in page's message for an error of a sign-in through SSO.
func ssoSignInError(err error) (int, string) {
	switch {
	case errors.Is(err, sso.ErrNoDomain):
		return http.StatusBadRequest, "signin.passwordneeded"
	case errors.Is(err, sso.ErrFlow), errors.Is(err, sso.ErrConnectionGone):
		return http.StatusBadRequest, "signin.sso.flow"
	case errors.Is(err, sso.ErrEmail):
		return http.StatusForbidden, "signin.sso.email"
	case errors.Is(err, sso.ErrGroups):
		return http.StatusForbidden, "signin.sso.groups"
	case errors.Is(err, sso.ErrNoRole):
		return http.StatusForbidden, "signin.sso.norole"
	case errors.Is(err, sso.ErrAccountExists):
		return http.StatusConflict, "signin.sso.exists"
	case errors.Is(err, sso.ErrNotFresh):
		return http.StatusForbidden, "signin.sso.notfresh"
	case errors.Is(err, sso.ErrTransient):
		return http.StatusForbidden, "signin.sso.transient"
	case errors.Is(err, sso.ErrDenied):
		return http.StatusForbidden, "signin.sso.denied"
	case errors.Is(err, sso.ErrProvider):
		return http.StatusBadGateway, "signin.sso.provider"
	case errors.Is(err, sso.ErrDisabled):
		return http.StatusForbidden, "signin.sso.disabled"
	case errors.Is(err, sso.ErrClosed):
		return http.StatusForbidden, "signin.sso.closed"
	case errors.Is(err, sso.ErrLinkAccount):
		return http.StatusForbidden, "signin.sso.linkaccount"
	case errors.Is(err, sso.ErrLinkEmail):
		return http.StatusForbidden, "signin.sso.linkemail"
	case errors.Is(err, sso.ErrLinkTaken):
		return http.StatusConflict, "signin.sso.linktaken"
	case errors.Is(err, sso.ErrLinkOther):
		return http.StatusForbidden, "signin.sso.linkother"
	case errors.Is(err, sso.ErrInvitation):
		return http.StatusForbidden, "signin.sso.invitation"
	case errors.Is(err, sso.ErrInvitationEmail):
		return http.StatusForbidden, "signin.sso.invitationemail"
	}
	return authError(err)
}

// ssoStart starts a sign-in through a connection: the e-mail's (connectionID "") or the one named; fresh asks the
// provider to sign in afresh (the panel asks for it before a wmanager-sign code or a passkey).
func (s *Server) ssoStart(w http.ResponseWriter, r *http.Request, email, connectionID string, fresh bool) {
	s.ssoGo(w, r, func(redirect string) (sso.Started, error) {
		return sso.Start(r.Context(), s.Store, s.targetClient(), email, connectionID, redirect, fresh, s.Auth.Now())
	}, func(status int, key string) {
		s.render(w, r, status, "signin", nil, Page{Error: key})
	})
}

// ssoLinkAccount links the account signed in (a password and the second factor) to the SSO connection of its
// e-mail's domain (v1.3, requirement 20a): a sign-in through it, made afresh, the provider's e-mail the account's; from
// then on only through the provider. Its second factor given within auth.FreshFor, as for a passkey: a session stolen
// later would link the account and set up its new TOTP. Refused, the account's page says why.
func (s *Server) ssoLinkAccount(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	refuse := func(status int, key string) {
		s.accountPage(w, r, ses, AccountPage{LinkError: key}, status)
	}
	if err := s.Auth.Fresh(r.Context(), token(r)); errors.Is(err, auth.ErrStale) {
		refuse(http.StatusForbidden, "account.ssostale")
		return
	} else if err != nil {
		s.internal(w, r, err)
		return
	}
	s.ssoGo(w, r, func(redirect string) (sso.Started, error) {
		return sso.StartLink(r.Context(), s.Store, s.targetClient(), ses.AccountID, redirect, s.Auth.Now())
	}, refuse)
}

// ssoLinkAllow is the server owner's consent to link an account to SSO at its next sign-in through the connection of
// its e-mail's domain, for sso.ConsentLife.
func (s *Server) ssoLinkAllow(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	_, err := sso.Allow(r.Context(), s.Store, ses.AccountID, r.PostFormValue("account"), s.Auth.Now())
	switch {
	case errors.Is(err, sso.ErrLinkAccount):
		s.fail(w, r, http.StatusBadRequest, "signin.sso.linkaccount")
	case errors.Is(err, sso.ErrNoDomain):
		s.fail(w, r, http.StatusBadRequest, "admin.ssonone")
	case errors.Is(err, sso.ErrLinkOther):
		s.fail(w, r, http.StatusBadRequest, "signin.sso.linkother")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
	}
}

// ssoAllowAll is the server owner's consent at once: every account of an approved domain, or among a company's
// members, there is to link (20c).
func (s *Server) ssoAllowAll(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	sc := sso.Scope{Domain: r.PostFormValue("domain"), Company: r.PostFormValue("company")}
	n, _, err := sso.AllowAll(r.Context(), s.Store, ses.AccountID, sc, s.Auth.Now())
	if err != nil {
		s.ssoAtOnceError(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/sso?done=allowall&n="+strconv.Itoa(n), http.StatusSeeOther)
}

// ssoWithdrawAll takes the server owner's consents of a domain's accounts, or a company's members', back.
func (s *Server) ssoWithdrawAll(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	sc := sso.Scope{Domain: r.PostFormValue("domain"), Company: r.PostFormValue("company")}
	n, err := sso.WithdrawAll(r.Context(), s.Store, ses.AccountID, sc, s.Auth.Now())
	if err != nil {
		s.ssoAtOnceError(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/sso?done=withdrawall&n="+strconv.Itoa(n), http.StatusSeeOther)
}

func (s *Server) ssoAtOnceError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, sso.ErrScope) {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	s.ssoError(w, r, err)
}

// ssoLinkWithdraw takes the server owner's consent to link an account back.
func (s *Server) ssoLinkWithdraw(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if err := sso.Withdraw(r.Context(), s.Store, ses.AccountID, r.PostFormValue("account")); err != nil {
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

// ssoGo starts a sign-in (or a link) and sends the browser to the provider, its state bound to the browser; refused,
// refuse says why.
func (s *Server) ssoGo(w http.ResponseWriter, r *http.Request, begin func(redirect string) (sso.Started, error), refuse func(status int, key string)) {
	if err := s.Auth.Allow(s.clientAddr(r)); err != nil {
		status, key := authError(err)
		refuse(status, key)
		return
	}
	redirect := s.ssoRedirect()
	if redirect == "" {
		refuse(http.StatusServiceUnavailable, "sso.nopublicurl")
		return
	}
	st, err := begin(redirect)
	if err != nil {
		if errors.Is(err, sso.ErrProvider) {
			s.Log.Warn("an SSO provider's discovery failed", "err", err)
		}
		status, key := ssoSignInError(err)
		if key == "" {
			s.internal(w, r, err)
			return
		}
		refuse(status, key)
		return
	}
	if st.SAML {
		http.SetCookie(w, &http.Cookie{Name: SAMLCookie, Value: st.State, Path: "/", MaxAge: int(sso.FlowLife.Seconds()), Secure: true,
			HttpOnly: true, SameSite: http.SameSiteNoneMode})
	} else {
		http.SetCookie(w, &http.Cookie{Name: SSOCookie, Value: st.State, Path: "/", MaxAge: int(sso.FlowLife.Seconds()), Secure: true,
			HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	s.render(w, r, http.StatusOK, "ssogo", nil, Page{Data: SSOGo{URL: st.URL}})
}

// inviteSSO is POST /invite/{token}/sso (v1.5, part 44d-3, decided 2027-01-01): at the invitation's page, signed out,
// for an e-mail with no account here in a company with an SSO connection of its own, a sign-in through it, whose end
// makes the account of SSO's of the e-mail though the provider's groups give it no role (sso.StartInvitation). Signed
// in, the home page leads back to the invitation (its cookie), accepted as any is.
func (s *Server) inviteSSO(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	i, err := records.InvitationOf(r.Context(), s.Store, tok, s.Auth.Now())
	if err != nil && !errors.Is(err, records.ErrNoInvitation) {
		s.internal(w, r, err)
		return
	}
	refuse := func(status int, key string) {
		p := InvitePage{Token: tok, Error: key}
		if err == nil {
			p.Invitation = &i
		}
		s.render(w, r, status, "invite", nil, Page{Data: p})
	}
	switch {
	case err != nil:
		refuse(http.StatusNotFound, "invite.bad")
		return
	case !i.SSO || i.Account != "":
		refuse(http.StatusConflict, "invite.changed")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: inviteCookie, Value: tok, Path: "/", MaxAge: 3600, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	s.ssoGo(w, r, func(redirect string) (sso.Started, error) {
		return sso.StartInvitation(r.Context(), s.Store, s.targetClient(), i.CompanyID, i.EmployeeID, i.Email, redirect, s.Auth.Now())
	}, func(status int, key string) {
		if key == "signin.passwordneeded" { // no connection of the company's signs the e-mail in (its domain): the page says so
			i.SSODomain, key = false, ""
		}
		refuse(status, key)
	})
}

// ssoLink is a connection's own link: its sign-in, whatever the e-mail.
func (s *Server) ssoLink(w http.ResponseWriter, r *http.Request) {
	s.ssoStart(w, r, "", r.PathValue("connection"), r.URL.Query().Get("fresh") == "1")
}

// ssoCallback finishes a sign-in the provider sent back: its state the browser's, the provider's answer checked, a
// session made (full when the provider proved its second factor, else the panel's own next), then a page of the
// panel's own that goes on.
func (s *Server) ssoCallback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(SSOCookie)
	http.SetCookie(w, &http.Cookie{Name: SSOCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	q := r.URL.Query()
	state := q.Get("state")
	if err != nil || state == "" || c.Value != state {
		s.render(w, r, http.StatusBadRequest, "signin", nil, Page{Error: "signin.sso.flow"})
		return
	}
	if q.Get("error") != "" { // the provider refused (the person cancelled, the app isn't theirs): the flow goes
		if err := sso.Cancel(r.Context(), s.Store, state); err != nil {
			s.internal(w, r, err)
			return
		}
		s.render(w, r, http.StatusForbidden, "signin", nil, Page{Error: "signin.sso.denied"})
		return
	}
	addr := s.clientAddr(r)
	if err := s.Auth.Allow(addr); err != nil {
		status, key := authError(err)
		s.render(w, r, status, "signin", nil, Page{Error: key})
		return
	}
	res, err := sso.Finish(r.Context(), s.Store, s.targetClient(), state, q.Get("code"), s.ssoRedirect(), s.Auth.Now())
	s.ssoSignedIn(w, r, addr, res, err)
}

// samlACS is the assertion consumer service (v1.3, requirement 20b): a SAML provider's answer, posted from its site
// (no CSRF token, the cross-origin protection passed by), its RelayState the browser's sign-in under way, checked as
// FinishSAML says; then as ssoCallback.
func (s *Server) samlACS(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(SAMLCookie)
	http.SetCookie(w, &http.Cookie{Name: SAMLCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
	state := r.PostFormValue("RelayState")
	if err != nil || state == "" || c.Value != state {
		s.render(w, r, http.StatusBadRequest, "signin", nil, Page{Error: "signin.sso.flow"})
		return
	}
	base := strings.TrimSuffix(s.PublicURL, "/")
	if base == "" {
		s.render(w, r, http.StatusServiceUnavailable, "signin", nil, Page{Error: "sso.nopublicurl"})
		return
	}
	addr := s.clientAddr(r)
	if err := s.Auth.Allow(addr); err != nil {
		status, key := authError(err)
		s.render(w, r, status, "signin", nil, Page{Error: key})
		return
	}
	res, err := sso.FinishSAML(r.Context(), s.Store, state, r.PostFormValue("SAMLResponse"), base, s.Auth.Now())
	s.ssoSignedIn(w, r, addr, res, err)
}

// ssoSignedIn makes the session of a sign-in through SSO (err its refusal): full when the provider proved its second
// factor, else at the password step with the panel's own next; then a page of the panel's own that goes on.
func (s *Server) ssoSignedIn(w http.ResponseWriter, r *http.Request, addr string, res sso.Result, err error) {
	if err != nil {
		status, key := ssoSignInError(err)
		if key == "" {
			s.internal(w, r, err)
			return
		}
		// Each refusal in the server's log (a provider's e-mail of an account there already is in the audit log too)
		s.Log.Warn("an SSO sign-in refused", "err", err)
		s.render(w, r, status, "signin", nil, Page{Error: key})
		return
	}
	tok, err := s.Auth.SignInSSO(r.Context(), addr, res.AccountID, res.ConnectionID, res.AuthTime, res.Proven)
	if err != nil {
		status, key := authError(err)
		if key == "" {
			s.internal(w, r, err)
			return
		}
		s.render(w, r, status, "signin", nil, Page{Error: key})
		return
	}
	next := "/"
	if !res.Proven {
		s.setCookie(w, tok, auth.PasswordStage)
		next = "/signin/code"
		if ses, err := s.Auth.Lookup(r.Context(), tok); err == nil && !ses.HasTOTP {
			next = "/signin/totp"
		}
	} else {
		s.setCookie(w, tok, auth.SSOSessionMax)
	}
	s.render(w, r, http.StatusOK, "ssogo", nil, Page{Data: SSOGo{URL: next}})
}
