package web

import (
	"errors"
	"net/http"

	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/records"
)

// An employee's account of a passkey alone (v1.5, part 44d-2; docs/signin.md, "An employee's passkey"): made at an
// invitation's page (its passkey made there), it signs in at the sign-in page with the passkey alone, no e-mail typed.
// These requests come signed out: http.CrossOriginProtection refuses them from another site, as it does /signin's.

// passkeyAloneCookie names a sign-in's ceremony, between its two requests (only for them, minutes long).
const passkeyAloneCookie = "wm_passkey"

const passkeyAlonePath = "/signin/passkey-alone/"

// passkeyAloneBegin is POST /signin/passkey-alone/begin: the options of navigator.credentials.get, a discoverable
// passkey's, the person verified by it.
func (s *Server) passkeyAloneBegin(w http.ResponseWriter, r *http.Request) {
	rp, err := s.rp()
	if err == nil {
		var tok string
		var opts []byte
		if tok, opts, err = s.Auth.BeginPasskeyAlone(r.Context(), rp, s.clientAddr(r)); err == nil {
			http.SetCookie(w, &http.Cookie{Name: passkeyAloneCookie, Value: tok, Path: passkeyAlonePath, MaxAge: 300,
				Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			jsonOut(w, http.StatusOK, opts)
			return
		}
	}
	s.jsonFail(w, r, err)
}

// passkeyAloneFinish is POST /signin/passkey-alone/finish: the account's full session, of a passkey alone; a
// member's passkey is refused (its password first: "second").
func (s *Server) passkeyAloneFinish(w http.ResponseWriter, r *http.Request) {
	body, err := readJSON(r)
	rp, err2 := s.rp()
	if err == nil {
		err = err2
	}
	ceremony := ""
	if c, cerr := r.Cookie(passkeyAloneCookie); cerr == nil {
		ceremony = c.Value
	}
	http.SetCookie(w, &http.Cookie{Name: passkeyAloneCookie, Path: passkeyAlonePath, MaxAge: -1, Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode})
	var full string
	if err == nil {
		full, err = s.Auth.FinishPasskeyAlone(r.Context(), rp, s.clientAddr(r), ceremony, body)
	}
	if errors.Is(err, auth.ErrPasskeySecond) {
		jsonOut(w, http.StatusBadRequest, []byte(`{"error":"second"}`))
		return
	}
	if err != nil {
		s.jsonFail(w, r, err)
		return
	}
	s.setCookie(w, full, auth.SessionMax)
	jsonOut(w, http.StatusOK, []byte(`{"redirect":"/"}`))
}

// invitePasskeyBegin is POST /invite/{token}/passkey/begin: the options of navigator.credentials.create for the
// employee's passkey alone (a new account's, or one replacing its passkeys).
func (s *Server) invitePasskeyBegin(w http.ResponseWriter, r *http.Request) {
	rp, err := s.rp()
	if err == nil {
		var opts []byte
		replace := r.URL.Query().Get("for") == "replace" // the page's: a new account's, or the e-mail's account's replaced
		if opts, err = records.BeginPasskeyInvitation(r.Context(), s.Store, s.Auth, rp, r.PathValue("token"), replace, s.Auth.Now()); err == nil {
			jsonOut(w, http.StatusOK, opts)
			return
		}
	}
	s.inviteJSONFail(w, r, err)
}

// invitePasskeyFinish is POST /invite/{token}/passkey/finish?name=: the passkey kept, the employee bound, the account
// signed in; to the employee's own page.
func (s *Server) invitePasskeyFinish(w http.ResponseWriter, r *http.Request) {
	body, err := readJSON(r)
	rp, err2 := s.rp()
	if err == nil {
		err = err2
	}
	var i records.Invitation
	var full string
	if err == nil {
		i, full, err = records.TakePasskeyInvitation(r.Context(), s.Store, s.Auth, rp, r.PathValue("token"), r.URL.Query().Get("name"), body, s.Auth.Now())
	}
	if err != nil {
		s.inviteJSONFail(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: inviteCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	s.setCookie(w, full, auth.SessionMax)
	jsonOut(w, http.StatusOK, []byte(`{"redirect":"/c/`+i.CompanyID+`/statistics/me"}`))
}

// inviteJSONFail answers an invitation's passkey request refused: "invalid" (the invitation), "account" (the e-mail
// has an account signing in otherwise: the page shows how), else as a passkey's (jsonFail).
func (s *Server) inviteJSONFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, records.ErrNoInvitation):
		jsonOut(w, http.StatusNotFound, []byte(`{"error":"invalid"}`))
	case errors.Is(err, records.ErrHasAccount), errors.Is(err, records.ErrAccountDisabled), errors.Is(err, records.ErrSSOCompany),
		errors.Is(err, records.ErrAccountChanged), errors.Is(err, records.ErrNotBound), errors.Is(err, records.ErrSSORequired):
		jsonOut(w, http.StatusConflict, []byte(`{"error":"account"}`))
	default:
		s.jsonFail(w, r, err)
	}
}
