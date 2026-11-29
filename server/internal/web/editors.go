package web

import (
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/internal/pkglist"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The next state's editors (stage 4a-2, docs/state.md): its groups, the default groups and the computers on one
// page; its package lists, each checked as the payload reads it (internal/pkglist), with what every computer will
// install. Each form names what the administrator saw (seen): a change made meanwhile refuses it.

// Flash is what a form just did wrong: a message key, or the check's own words.
type Flash struct {
	Key  string
	Args []any
	Text string
}

// GroupsPage is the editor of the groups and the computers.
type GroupsPage struct {
	Company   accounts.Company
	Next      statements.Next
	Groups    []statements.Group
	Computers []ComputerRow
	Flash     *Flash
}

// ComputerRow is a computer as the editor shows it: enrolled, listed in the draft, or both.
type ComputerRow struct {
	ID, Name    string
	Enrolled    bool
	LastContact time.Time
	Listed      bool
	Groups      string // as typed: in order, separated by commas
}

// ListsPage is the package lists and what each computer installs.
type ListsPage struct {
	Company  accounts.Company
	Next     statements.Next
	Lists    []ListRow
	Previews []Preview
	Flash    *Flash
}

// ListRow is one package list.
type ListRow struct {
	Group    string // "" for the common list
	Path     string // "" when the group has none yet
	Packages int
	Error    string
}

// Preview is what one computer (or a computer not listed yet) installs.
type Preview struct {
	Name, ID string // "" for a computer not listed yet
	Groups   []string
	Packages []pkglist.Package
	Notes    []pkglist.Note
	Error    string
}

// ListPage edits one package list.
type ListPage struct {
	Company accounts.Company
	Next    statements.Next
	Group   string
	Text    string
	Flash   *Flash
}

// adminCompany is the company of the path, for one of its administrators; it answers itself otherwise.
func (s *Server) adminCompany(w http.ResponseWriter, r *http.Request, ses auth.Session) (accounts.Company, bool) {
	c, ok, err := s.companyOf(r, ses)
	switch {
	case err != nil:
		s.internal(w, r, err)
	case !ok:
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case c.Role != "admin":
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	default:
		return c, true
	}
	return c, false
}

// nextOf is the company's next state; it answers itself when it can't be read.
func (s *Server) nextOf(w http.ResponseWriter, r *http.Request, ses auth.Session, c accounts.Company) (statements.Next, bool) {
	n, err := statements.NextState(r.Context(), s.Store, ses.AccountID, c.ID, s.draftDefaults())
	switch {
	case errors.Is(err, statements.ErrUnreadable):
		s.showState(w, r, ses, StatePage{})
		return n, false
	case err != nil:
		s.internal(w, r, err)
		return n, false
	}
	return n, true
}

func (s *Server) groupsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showGroups(w, r, ses, nil)
}

func (s *Server) showGroups(w http.ResponseWriter, r *http.Request, ses auth.Session, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	enrolled, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p := GroupsPage{Company: c, Next: n, Groups: statements.Groups(n.Draft), Flash: f}
	rows := map[string]*ComputerRow{}
	var order []string
	for _, e := range enrolled {
		rows[e.ID] = &ComputerRow{ID: e.ID, Name: e.Name, Enrolled: true, LastContact: e.LastContact}
		order = append(order, e.ID)
	}
	for _, dc := range n.Draft.Computers {
		row, ok := rows[dc.ID]
		if !ok {
			row = &ComputerRow{ID: dc.ID}
			rows[dc.ID] = row
			order = append(order, dc.ID)
		}
		row.Name, row.Listed, row.Groups = dc.Name, true, strings.Join(dc.Groups, ", ")
	}
	for _, id := range order {
		p.Computers = append(p.Computers, *rows[id])
	}
	status := http.StatusOK
	if f != nil {
		status = http.StatusConflict
	}
	s.render(w, r, status, "state_groups", &ses, Page{Data: p})
}

// names reads a list of groups as typed: separated by commas or spaces, in order.
func names(typed string) []string {
	return strings.FieldsFunc(typed, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n' })
}

// editNext makes an edit of the next state from a form, then goes back to the page; what fails is shown on it.
func (s *Server) editNext(w http.ResponseWriter, r *http.Request, ses auth.Session, back string,
	show func(*Flash), edit func(c accounts.Company, d *verify.StateDraft) error) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	_, err := statements.EditNext(r.Context(), s.Store, ses.AccountID, c.ID, r.PostFormValue("seen"), s.draftDefaults(),
		func(d *verify.StateDraft) error { return edit(c, d) })
	if f := flashOf(err); f != nil {
		show(f)
		return
	}
	if err != nil {
		if errors.Is(err, statements.ErrNotAdmin) || errors.Is(err, statements.ErrNotMember) {
			s.fail(w, r, http.StatusForbidden, "error.forbidden")
			return
		}
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/c/"+c.ID+back, http.StatusSeeOther)
}

// flashOf is what an edit's error says on its page, or nil for one that isn't the administrator's to correct.
func flashOf(err error) *Flash {
	var le *pkglist.Error
	switch {
	case err == nil:
		return nil
	case errors.Is(err, statements.ErrChanged):
		return &Flash{Key: "state.changed"}
	case errors.Is(err, statements.ErrNoGroup):
		return &Flash{Key: "editor.nogroup"}
	case errors.Is(err, statements.ErrGroupTaken):
		return &Flash{Key: "editor.grouptaken"}
	case errors.Is(err, statements.ErrNotEnrolled):
		return &Flash{Key: "editor.notenrolled"}
	case errors.Is(err, statements.ErrTooLarge):
		return &Flash{Key: "editor.toolarge"}
	case errors.As(err, &le):
		return &Flash{Key: "editor.list." + le.Kind, Args: []any{le.Line, le.Value, le.First}}
	case errors.Is(err, verify.ErrStatement):
		return &Flash{Key: "state.problem", Text: err.Error()}
	}
	return nil
}

func (s *Server) newGroup(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showGroups(w, r, ses, f) }
	name := strings.TrimSpace(r.PostFormValue("name"))
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := verify.CheckGroupName(name); err != nil {
		show(flashOf(err))
		return
	}
	h, err := statements.PutFile(r.Context(), s.Store, ses.AccountID, c.ID, []byte("# The packages of the group "+name+"\n"))
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.editNext(w, r, ses, "/state/groups", show, func(_ accounts.Company, d *verify.StateDraft) error {
		return statements.AddGroup(d, name, hex.EncodeToString(h[:]))
	})
}

func (s *Server) renameGroup(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.editNext(w, r, ses, "/state/groups", func(f *Flash) { s.showGroups(w, r, ses, f) },
		func(_ accounts.Company, d *verify.StateDraft) error {
			return statements.RenameGroup(d, r.PostFormValue("group"), strings.TrimSpace(r.PostFormValue("name")))
		})
}

func (s *Server) removeGroup(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showGroups(w, r, ses, f) }
	if r.PostFormValue("confirm") != r.PostFormValue("group") {
		show(&Flash{Key: "editor.confirmremove"})
		return
	}
	s.editNext(w, r, ses, "/state/groups", show, func(_ accounts.Company, d *verify.StateDraft) error {
		return statements.RemoveGroup(d, r.PostFormValue("group"))
	})
}

func (s *Server) setDefaults(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.editNext(w, r, ses, "/state/groups", func(f *Flash) { s.showGroups(w, r, ses, f) },
		func(_ accounts.Company, d *verify.StateDraft) error {
			return statements.SetDefaults(d, names(r.PostFormValue("default")), names(r.PostFormValue("default_new")))
		})
}

func (s *Server) setComputer(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.editNext(w, r, ses, "/state/groups", func(f *Flash) { s.showGroups(w, r, ses, f) },
		func(c accounts.Company, d *verify.StateDraft) error {
			id, listed := r.PostFormValue("computer"), r.PostFormValue("listed") == "on"
			name := ""
			if i := slices.IndexFunc(d.Computers, func(dc verify.Computer) bool { return dc.ID == id }); i >= 0 {
				name = d.Computers[i].Name
			} else if listed {
				// A computer is added as it enrolled, by its id and name; the start of its id is typed in wmanager-sign
				enrolled, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
				if err != nil {
					return err
				}
				i := slices.IndexFunc(enrolled, func(e computers.Computer) bool { return e.ID == id })
				if i < 0 {
					return statements.ErrNotEnrolled
				}
				name = enrolled[i].Name
			}
			return statements.SetComputer(d, id, name, listed, names(r.PostFormValue("groups")))
		})
}

// --- package lists

func (s *Server) listsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	p := ListsPage{Company: c, Next: n}
	parsed := map[string][]pkglist.Package{} // by group, lower case; "" for the common list
	failed := map[string]string{}
	read := func(group string) {
		row := ListRow{Group: group}
		path, has := statements.ListOf(n.Draft, group)
		if has {
			row.Path = path
			ps, err := s.readList(r, ses, c, n.Draft.Files[path])
			if err != nil {
				row.Error = err.Error()
				failed[strings.ToLower(group)] = row.Error
			} else {
				row.Packages, parsed[strings.ToLower(group)] = len(ps), ps
			}
		}
		p.Lists = append(p.Lists, row)
	}
	read("")
	for _, g := range statements.Groups(n.Draft) {
		read(g.Name)
	}
	st := verify.State{Computers: n.Draft.Computers, Default: n.Draft.Default, DefaultNew: n.Draft.DefaultNew}
	preview := func(name, id string) {
		v := st.ViewOf(id)
		pv := Preview{Name: name, ID: id, Groups: v.Groups}
		var lists []pkglist.List
		if v.Listed {
			lists = append(lists, pkglist.List{Label: "choco-reqs.txt", Packages: parsed[""]})
			if e := failed[""]; e != "" {
				pv.Error = e
			}
		}
		for _, g := range v.Groups {
			if e := failed[strings.ToLower(g)]; e != "" {
				pv.Error = g + ": " + e
			}
			lists = append(lists, pkglist.List{Label: g, Group: true, Packages: parsed[strings.ToLower(g)]})
		}
		pv.Packages, pv.Notes = pkglist.Merge(lists)
		p.Previews = append(p.Previews, pv)
	}
	for _, dc := range n.Draft.Computers {
		preview(dc.Name, dc.ID)
	}
	preview("", "")
	s.render(w, r, http.StatusOK, "state_lists", &ses, Page{Data: p})
}

// readList is a package list of the draft, by its hash, read as the payload reads it.
func (s *Server) readList(r *http.Request, ses auth.Session, c accounts.Company, hash string) ([]pkglist.Package, error) {
	h, err := hex.DecodeString(hash)
	if err != nil || len(h) != 32 {
		return nil, verify.ErrStatement
	}
	content, err := statements.File(r.Context(), s.Store, ses.AccountID, c.ID, [32]byte(h))
	if err != nil {
		return nil, err
	}
	return pkglist.Parse(string(content))
}

func (s *Server) listPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showList(w, r, ses, r.URL.Query().Get("group"), nil, nil)
}

// showList shows a list's editor: what is saved, or the text just typed with what is wrong in it.
func (s *Server) showList(w http.ResponseWriter, r *http.Request, ses auth.Session, group string, typed *string, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	if group != "" && !slices.ContainsFunc(statements.Groups(n.Draft), func(g statements.Group) bool { return strings.EqualFold(g.Name, group) }) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	p := ListPage{Company: c, Next: n, Group: group, Flash: f}
	if typed != nil {
		p.Text = *typed
	} else if path, has := statements.ListOf(n.Draft, group); has {
		h, _ := hex.DecodeString(n.Draft.Files[path])
		content, err := statements.File(r.Context(), s.Store, ses.AccountID, c.ID, [32]byte(h))
		if err != nil {
			s.internal(w, r, err)
			return
		}
		p.Text = string(content)
	}
	status := http.StatusOK
	if f != nil {
		status = http.StatusConflict
	}
	s.render(w, r, status, "state_list", &ses, Page{Data: p})
}

// saveList saves a package list as typed, once the payload would read it: its lines end in LF, the last too.
func (s *Server) saveList(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	group := r.PostFormValue("group")
	text := strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n")
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	show := func(f *Flash) { s.showList(w, r, ses, group, &text, f) }
	if _, err := pkglist.Parse(text); err != nil {
		show(flashOf(err))
		return
	}
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	h, err := statements.PutFile(r.Context(), s.Store, ses.AccountID, c.ID, []byte(text))
	switch {
	case errors.Is(err, statements.ErrTooLarge):
		show(&Flash{Key: "editor.toolarge"})
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	s.editNext(w, r, ses, "/state/lists", show, func(_ accounts.Company, d *verify.StateDraft) error {
		return statements.SetList(d, group, hex.EncodeToString(h[:]))
	})
}
