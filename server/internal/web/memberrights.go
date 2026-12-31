package web

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// A person's rights in the panel (requirement 24, decided 2026-12-01, docs/server.md "People's rights in the
// panel"): seeing the data of the computers of their units, starting the actions approved in advance there. Set by
// the company's administrators; checked by the server only (statements.Scope). The rights the computers check are
// the signed state's (the page "People" of the next state).

// MemberRightsPage is a person's rights in the panel, for one of the company's administrators.
type MemberRightsPage struct {
	Company   accounts.Company
	Member    accounts.Member
	Form      statements.MemberRights
	Rights    []string
	Groups    []string          // the groups of the newest state, and those of the person's it names otherwise
	Planned   []string          // the person's groups the newest state doesn't have (given ahead)
	Computers []verify.Computer // the computers the newest state lists
	Saved     bool
	Error     string
	// PerRight are the person's rights each over its own groups, as an SSO sign-in gave them (none: every right
	// over the units below), said before the form, whose saving gives every right its units
	PerRight []RightGroups
}

// RightGroups is a right and the groups it is given over.
type RightGroups struct {
	Right  string
	Groups []string
}

func (s *Server) memberRightsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showMemberRights(w, r, ses, "", nil)
}

func (s *Server) showMemberRights(w http.ResponseWriter, r *http.Request, ses auth.Session, errKey string, form *statements.MemberRights) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if c.Role != "admin" {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	members, err := accounts.Members(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	i := slices.IndexFunc(members, func(m accounts.Member) bool { return m.AccountID == r.PathValue("account") && m.Role == "person" })
	if i < 0 {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	p := MemberRightsPage{Company: c, Member: members[i], Rights: statements.ServerRights, Error: errKey,
		Saved: r.URL.Query().Get("saved") == "1" && errKey == ""}
	all, err := statements.MemberRightsOf(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	// The rights kept: each right's groups said (after a save refused too, nothing changed by it), the form as typed
	if kept := all[p.Member.AccountID]; len(kept.RightGroups) > 0 {
		for _, right := range kept.Rights {
			p.PerRight = append(p.PerRight, RightGroups{Right: right, Groups: kept.GroupsOf(right)})
		}
	}
	if p.Form = all[p.Member.AccountID]; form != nil {
		p.Form = *form
	}
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if st != nil {
		add := func(g string) {
			if g != "" && !slices.ContainsFunc(p.Groups, func(x string) bool { return strings.EqualFold(x, g) }) {
				p.Groups = append(p.Groups, g)
			}
		}
		for _, g := range st.Default {
			add(g)
		}
		for _, pc := range st.Computers {
			for _, g := range pc.Groups {
				add(g)
			}
		}
		for path := range st.Files {
			if rest, ok := strings.CutPrefix(path, "groups/"); ok {
				g, _, _ := strings.Cut(rest, "/")
				add(g)
			}
		}
		// The person's other groups: those the state names otherwise (an action's, a version's), and those it doesn't
		// have, given ahead, shown as such, so that saving the form again keeps them
		in := statements.GroupNames(st)
		for _, g := range p.Form.Groups {
			if slices.ContainsFunc(in, func(x string) bool { return strings.EqualFold(x, g) }) {
				add(g)
			}
		}
		slices.SortFunc(p.Groups, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		p.Computers = slices.Clone(st.Computers)
		slices.SortFunc(p.Computers, func(a, b verify.Computer) int { return strings.Compare(a.Name, b.Name) })
	}
	for _, g := range p.Form.Groups {
		if !slices.ContainsFunc(p.Groups, func(x string) bool { return strings.EqualFold(x, g) }) {
			p.Planned = append(p.Planned, g)
		}
	}
	status := http.StatusOK
	if p.Error != "" {
		status = http.StatusBadRequest
	}
	s.render(w, r, status, "member_rights", &ses, Page{Data: p})
}

// saveMemberRights sets the person's rights in the panel from the form, all of them.
func (s *Server) saveMemberRights(w http.ResponseWriter, r *http.Request, ses auth.Session) {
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
	mr := statements.MemberRights{Groups: r.PostForm["groups"], Computers: r.PostForm["computers"], Rights: r.PostForm["rights"]}
	account := r.PathValue("account")
	err = statements.SetMemberRights(r.Context(), s.Store, ses.AccountID, c.ID, account, mr)
	switch {
	case errors.Is(err, statements.ErrBadRights):
		s.showMemberRights(w, r, ses, "memberrights.bad", &mr)
	case errors.Is(err, statements.ErrNotPerson):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case errors.Is(err, statements.ErrNotAdmin), errors.Is(err, statements.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/member/"+account+"?saved=1", http.StatusSeeOther)
	}
}
