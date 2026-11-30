package web

import (
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The people in the panel (stage 4a-5, docs/state.md): those who aren't administrators, with the rights the
// computers check (single jobs; a remote session's parts come with v2), their units (groups, computers), the secrets
// their jobs may use, and their keys, chosen among those the company's members registered from their own
// wmanager-sign. The panel's choice of a key is only the server's word: wmanager-sign asks for each new key's
// fingerprint, typed as the person reads it from their own wmanager-sign, before it signs the state.

// PeoplePage is the people of the next state.
type PeoplePage struct {
	Company accounts.Company
	Next    statements.Next
	People  []PersonRow
	Flash   *Flash
}

// PersonRow is a person as the list shows them.
type PersonRow struct {
	verify.Person
	KeyNames      []string // each key by its fingerprint, and who registered it
	ComputerNames []string
}

// PersonPage is a person's form: a new one when Was is "".
type PersonPage struct {
	Company   accounts.Company
	Next      statements.Next
	Was       string
	Form      verify.Person
	Keys      []KeyChoice
	Groups    []string
	Computers []verify.Computer
	Rights    []string
	Secrets   []string
	Flash     *Flash
}

// KeyChoice is a key a person may be given: one the company's members registered, or one the person has already.
type KeyChoice struct {
	ID, Fingerprint, Email string
}

func keyFingerprint(id string) string {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 32 {
		return "?"
	}
	return verify.Fingerprint([32]byte(b))
}

func (s *Server) peoplePage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showPeople(w, r, ses, nil)
}

func (s *Server) showPeople(w http.ResponseWriter, r *http.Request, ses auth.Session, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	keys, err := chains.CompanyKeys(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	who := map[string]string{}
	for _, k := range keys {
		who[k.ID] = k.Email
	}
	names := map[string]string{}
	for _, co := range n.Draft.Computers {
		names[co.ID] = co.Name
	}
	p := PeoplePage{Company: c, Next: n, Flash: f}
	for _, pe := range n.Draft.People {
		row := PersonRow{Person: pe}
		for _, k := range pe.Keys {
			kn := keyFingerprint(k.ID)
			if e := who[k.ID]; e != "" {
				kn += " (" + e + ")"
			}
			row.KeyNames = append(row.KeyNames, kn)
		}
		for _, id := range pe.Computers {
			row.ComputerNames = append(row.ComputerNames, names[id])
		}
		p.People = append(p.People, row)
	}
	s.render(w, r, f.status(), "state_people", &ses, Page{Data: p})
}

func (s *Server) personPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showPerson(w, r, ses, r.URL.Query().Get("name"), nil, nil)
}

// showPerson shows a person's form: typed (what was posted) when there is, else the draft's person was ("" for a
// new one).
func (s *Server) showPerson(w http.ResponseWriter, r *http.Request, ses auth.Session, was string, typed *verify.Person, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	p := PersonPage{Company: c, Next: n, Was: was, Rights: verify.Rights, Secrets: n.Draft.Secrets, Computers: n.Draft.Computers, Flash: f}
	if was != "" {
		i := slices.IndexFunc(n.Draft.People, func(q verify.Person) bool { return q.Name == was })
		if i < 0 {
			s.fail(w, r, http.StatusNotFound, "error.notfound")
			return
		}
		p.Form = n.Draft.People[i]
	} else {
		p.Form = verify.Person{Rights: []string{"jobs"}}
	}
	if typed != nil {
		p.Form = *typed
	}
	for _, g := range statements.Groups(n.Draft) {
		p.Groups = append(p.Groups, g.Name)
	}
	keys, err := chains.CompanyKeys(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	taken := s.takenKeys(r, ses, c, n.Draft, was)
	seen := map[string]bool{}
	for _, k := range keys {
		if taken[k.ID] {
			continue // an administrator's, or another person's: the state takes neither
		}
		p.Keys = append(p.Keys, KeyChoice{ID: k.ID, Fingerprint: keyFingerprint(k.ID), Email: k.Email})
		seen[k.ID] = true
	}
	for _, k := range p.Form.Keys { // a key the person has that no member registers any more stays offered
		if !seen[k.ID] {
			p.Keys = append(p.Keys, KeyChoice{ID: k.ID, Fingerprint: keyFingerprint(k.ID)})
		}
	}
	s.render(w, r, f.status(), "state_person", &ses, Page{Data: p})
}

// savePerson puts the person posted in the next state: their keys from those registered (or theirs already).
func (s *Server) savePerson(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	was := r.PostFormValue("was")
	p := verify.Person{Name: strings.TrimSpace(r.PostFormValue("name")), Groups: r.PostForm["groups"],
		Computers: r.PostForm["computers"], Rights: r.PostForm["rights"], Secrets: r.PostForm["secrets"]}
	show := func(f *Flash) { s.showPerson(w, r, ses, was, &p, f) }
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	keys, err := chains.CompanyKeys(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	known := map[string][]byte{}
	for _, k := range keys {
		known[k.ID] = k.COSE
	}
	for _, q := range n.Draft.People {
		if q.Name == was {
			for _, k := range q.Keys {
				known[k.ID] = k.COSE
			}
		}
	}
	for _, id := range r.PostForm["keys"] {
		cose, ok := known[id]
		if !ok {
			show(&Flash{Key: "people.nokey"})
			return
		}
		p.Keys = append(p.Keys, verify.Key{ID: id, COSE: cose})
	}
	taken := s.takenKeys(r, ses, c, n.Draft, was)
	switch {
	case verify.CheckPersonName(p.Name) != nil:
		show(&Flash{Key: "people.badname"})
		return
	case s.adminNames(r, ses, c)[strings.ToLower(p.Name)]:
		show(&Flash{Key: "people.adminname"})
		return
	case slices.ContainsFunc(p.Keys, func(k verify.Key) bool { return taken[k.ID] }):
		show(&Flash{Key: "people.keytaken"})
		return
	case len(p.Keys) == 0:
		show(&Flash{Key: "people.nokeys"})
		return
	case len(p.Rights) == 0:
		show(&Flash{Key: "people.norights"})
		return
	}
	s.editNext(w, r, ses, "/state/people", show, func(d *verify.StateDraft) error {
		return statements.SetPerson(d, was, p)
	})
}

// takenKeys are the keys a person (other than was) can't be given: the administrators' (the newest admin list the
// server keeps: its word, wmanager-sign checks them against the list it verified) and the other people's.
func (s *Server) takenKeys(r *http.Request, ses auth.Session, c accounts.Company, d verify.StateDraft, was string) map[string]bool {
	out := map[string]bool{}
	if l := s.adminList(r, ses, c); l != nil {
		for _, ad := range l.Administrators {
			for _, k := range ad.Keys {
				out[k.ID] = true
			}
		}
	}
	for _, p := range d.People {
		if p.Name != was {
			for _, k := range p.Keys {
				out[k.ID] = true
			}
		}
	}
	return out
}

// adminNames are the administrators' names, in lower case: a person can't have one.
func (s *Server) adminNames(r *http.Request, ses auth.Session, c accounts.Company) map[string]bool {
	out := map[string]bool{}
	if l := s.adminList(r, ses, c); l != nil {
		for _, ad := range l.Administrators {
			out[strings.ToLower(ad.Name)] = true
		}
	}
	return out
}

// peopleAdmins is why a draft's people can't be signed under the admin list l, in the check's words: a person with
// an administrator's name or key ("" for none).
func peopleAdmins(d verify.StateDraft, l *verify.Admins) string {
	if l == nil {
		return ""
	}
	names, keys := map[string]bool{}, map[string]bool{}
	for _, ad := range l.Administrators {
		names[strings.ToLower(ad.Name)] = true
		for _, k := range ad.Keys {
			keys[k.ID] = true
		}
	}
	for _, p := range d.People {
		if names[strings.ToLower(p.Name)] {
			return "the person " + strconv.Quote(p.Name) + " has an administrator's name"
		}
		for _, k := range p.Keys {
			if keys[k.ID] {
				return p.Name + " has an administrator's key"
			}
		}
	}
	return ""
}

// adminList is the newest admin list the server keeps, unchecked (nil before the first, or one it can't read).
func (s *Server) adminList(r *http.Request, ses auth.Session, c accounts.Company) *verify.Admins {
	lists, err := chains.Load(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil || len(lists) == 0 {
		return nil
	}
	l, err := verify.ParseAdmins(lists[len(lists)-1].Statement)
	if err != nil {
		return nil
	}
	return l
}

func (s *Server) removePerson(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	name := r.PostFormValue("name")
	s.editNext(w, r, ses, "/state/people", func(f *Flash) { s.showPeople(w, r, ses, f) }, func(d *verify.StateDraft) error {
		return statements.RemovePerson(d, name)
	})
}
