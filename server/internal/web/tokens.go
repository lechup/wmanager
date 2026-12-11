package web

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/apitokens"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// A company's API tokens (v1.3, requirement 22; docs/api.md), for its administrators: made with their rights, units,
// actions, end and addresses; shown once; removed.

// TokensPage is the company's tokens, and the form to make one (its values after a refusal).
type TokensPage struct {
	Company   accounts.Company
	Tokens    []apitokens.Token
	Rights    []string
	Groups    []string          // the newest state's groups
	Computers []verify.Computer // the computers it lists
	Actions   []string          // its actions approved in advance a token may name
	Form      TokenForm
	Bad       string // the field refused: "name", "exists", "rights", "units", "actions", "addresses", "expires"
	Secret    string // the token just made, shown once
	Made      string // its name
	Removed   bool
	Now       time.Time
	MaxEnd    string // the furthest end the form takes (YYYY-MM-DD)
}

// TokenForm is the form's values.
type TokenForm struct {
	Name      string
	Rights    []string
	AllUnits  bool
	Groups    []string
	Computers []string
	Actions   []string
	Addresses string
	Expires   string // YYYY-MM-DD
}

func (s *Server) tokensPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	now := s.Auth.Now()
	s.showTokens(w, r, ses, TokensPage{Company: c, Removed: r.URL.Query().Get("removed") == "1",
		Form: TokenForm{Rights: []string{apitokens.RightData}, AllUnits: true, Expires: now.UTC().AddDate(0, 3, 0).Format(time.DateOnly)}})
}

func (s *Server) showTokens(w http.ResponseWriter, r *http.Request, ses auth.Session, p TokensPage) {
	var err error
	if p.Tokens, err = apitokens.List(r.Context(), s.Store, ses.AccountID, p.Company.ID); errors.Is(err, apitokens.ErrNotAdmin) {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	} else if err != nil {
		s.internal(w, r, err)
		return
	}
	st, err := s.newestState(r, ses, p.Company.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if st != nil {
		for _, g := range statements.Groups(verify.DraftOf(st)) {
			p.Groups = append(p.Groups, g.Name)
		}
		p.Computers = slices.Clone(st.Computers)
		slices.SortFunc(p.Computers, func(a, b verify.Computer) int { return strings.Compare(a.Name, b.Name) })
		for _, a := range st.Actions {
			if !slices.Contains(apitokens.Never, a.Name) {
				p.Actions = append(p.Actions, a.Name)
			}
		}
	}
	p.Rights, p.Now = apitokens.Rights, s.Auth.Now()
	// A token ends at the end of the day chosen (UTC), at most a year away
	p.MaxEnd = p.Now.UTC().Add(apitokens.MaxLife - 24*time.Hour).Format(time.DateOnly)
	status := http.StatusOK
	if p.Bad != "" {
		status = http.StatusBadRequest
	}
	s.render(w, r, status, "tokens", &ses, Page{Data: p, NoLang: p.Secret != ""})
}

// makeToken makes a token from the form, and shows it once.
func (s *Server) makeToken(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	f := TokenForm{Name: r.PostForm.Get("name"), Rights: r.PostForm["rights"], AllUnits: r.PostForm.Get("units") != "some",
		Groups: r.PostForm["groups"], Computers: r.PostForm["computers"], Actions: r.PostForm["actions"],
		Addresses: r.PostForm.Get("addresses"), Expires: r.PostForm.Get("expires")}
	refuse := func(field string) {
		s.showTokens(w, r, ses, TokensPage{Company: c, Form: f, Bad: field})
	}
	sp := apitokens.Spec{Name: f.Name, Rights: f.Rights, AllUnits: f.AllUnits, Groups: f.Groups, Computers: f.Computers,
		Actions: f.Actions}
	for _, a := range strings.FieldsFunc(f.Addresses, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			addr, err2 := netip.ParseAddr(a)
			if err2 != nil {
				refuse("addresses")
				return
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		sp.Addresses = append(sp.Addresses, p)
	}
	end, err := time.Parse(time.DateOnly, strings.TrimSpace(f.Expires))
	if err != nil {
		refuse("expires")
		return
	}
	sp.Expires = end.Add(24 * time.Hour) // the end of the day chosen
	secret, _, err := apitokens.Make(r.Context(), s.Store, ses.AccountID, c.ID, sp, s.Auth.Now())
	var bad *apitokens.BadError
	switch {
	case errors.As(err, &bad):
		refuse(bad.Field)
	case errors.Is(err, apitokens.ErrExists):
		refuse("exists")
	case errors.Is(err, apitokens.ErrNotAdmin):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	default:
		s.showTokens(w, r, ses, TokensPage{Company: c, Secret: secret, Made: strings.TrimSpace(f.Name),
			Form: TokenForm{Rights: []string{apitokens.RightData}, AllUnits: true,
				Expires: s.Auth.Now().UTC().AddDate(0, 3, 0).Format(time.DateOnly)}})
	}
}

func (s *Server) removeToken(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	switch err := apitokens.Remove(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("token")); {
	case errors.Is(err, apitokens.ErrNotAdmin):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, apitokens.ErrNoToken):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/tokens?removed=1", http.StatusSeeOther)
	}
}
