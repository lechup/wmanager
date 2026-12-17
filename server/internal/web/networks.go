package web

import (
	"errors"
	"net/http"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	nets "github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/records"
)

// The company's networks in the panel (v1.4, docs/v1.4.md "The common base: the company's networks"): those its
// computers report, each subnet behind a router's MAC address; an administrator names one and gives it a site, the only
// way it becomes the company's. Seen by the administrators, and by a person with "data" over a computer of its site
// (one without a site: a computer seen in it), who sees the computers of theirs only.

// NetworksPage is the company's networks a person may see.
type NetworksPage struct {
	Company  accounts.Company
	Networks []nets.Network
	IsAdmin  bool
}

// NetworkPage is one network.
type NetworkPage struct {
	Company accounts.Company
	Network nets.Network
	Sites   []records.Site // for an administrator's form
	IsAdmin bool
	Saved   bool
	Error   string
	// Name and Site are the form's: the network's, or what an administrator gave that was refused
	Name, Site string
}

func (s *Server) memberCompany(w http.ResponseWriter, r *http.Request, ses auth.Session) (accounts.Company, bool) {
	c, ok, err := s.companyOf(r, ses)
	switch {
	case err != nil:
		s.internal(w, r, err)
	case !ok:
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	default:
		return c, true
	}
	return c, false
}

func (s *Server) networksPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.memberCompany(w, r, ses)
	if !ok {
		return
	}
	may, err := s.recordsMay(r, ses, c) // nil for an administrator
	if err != nil {
		s.internal(w, r, err)
		return
	}
	list, err := nets.List(r.Context(), s.Store, ses.AccountID, c.ID, may)
	if err != nil {
		s.networkRefusal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "networks", &ses, Page{Data: NetworksPage{Company: c, Networks: list, IsAdmin: c.Role == "admin"}})
}

func (s *Server) networkPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showNetwork(w, r, ses, "", http.StatusOK)
}

func (s *Server) showNetwork(w http.ResponseWriter, r *http.Request, ses auth.Session, fault string, status int) {
	c, ok := s.memberCompany(w, r, ses)
	if !ok {
		return
	}
	may, err := s.recordsMay(r, ses, c) // nil for an administrator
	if err != nil {
		s.internal(w, r, err)
		return
	}
	n, err := nets.Of(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("network"), may)
	if err != nil {
		s.networkRefusal(w, r, err)
		return
	}
	p := NetworkPage{Company: c, Network: n, IsAdmin: c.Role == "admin", Error: fault,
		Saved: r.URL.Query().Get("saved") == "1" && fault == "", Name: n.Name, Site: n.SiteID}
	if fault != "" {
		p.Name, p.Site = r.PostForm.Get("name"), r.PostForm.Get("site")
	}
	if p.IsAdmin {
		if p.Sites, err = records.Sites(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	s.render(w, r, status, "network", &ses, Page{Data: p})
}

func (s *Server) saveNetwork(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	id := r.PathValue("network")
	err := nets.Set(r.Context(), s.Store, ses.AccountID, c.ID, id, r.PostForm.Get("name"), r.PostForm.Get("site"), s.Auth.Now())
	switch {
	case errors.Is(err, nets.ErrBadName):
		s.showNetwork(w, r, ses, "networks.badname", http.StatusBadRequest)
	case errors.Is(err, nets.ErrNoSite):
		s.showNetwork(w, r, ses, "networks.badsite", http.StatusBadRequest)
	case err != nil:
		s.networkRefusal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/network/"+id+"?saved=1", http.StatusSeeOther)
	}
}

func (s *Server) networkRefusal(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, nets.ErrNotAdmin), errors.Is(err, nets.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, nets.ErrNotFound):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	default:
		s.internal(w, r, err)
	}
}

// Hidden is how many computers seen in the network the person doesn't see.
func (p NetworkPage) Hidden() int { return p.Network.Computers - len(p.Network.Seen) }
