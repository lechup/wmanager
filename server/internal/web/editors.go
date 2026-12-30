package web

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/internal/pkglist"
	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The next state's editors (stage 4a-2, docs/state.md): its groups, the default groups and the computers on one
// page; its package lists, each checked as the payload reads it (internal/pkglist), with what every computer will
// install. Each form names what the administrator saw (seen): a change made meanwhile refuses it.

// Flash is what a form just did wrong: a message key, or the check's own words, and the answer's status (400 for
// what was typed, 409 for a change made meanwhile).
type Flash struct {
	Key    string
	Args   []any
	Text   string
	Value  string // the value at fault, shown after the message (a setting's)
	Status int
}

func (f *Flash) status() int {
	if f == nil {
		return http.StatusOK
	}
	if f.Status == 0 {
		return http.StatusBadRequest
	}
	return f.Status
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
	Problem  *Flash // why it doesn't read, if it doesn't
}

// Preview is what one computer (or a computer not listed yet) installs.
type Preview struct {
	Name, ID string // "" for a computer not listed yet
	Groups   []string
	Packages []pkglist.Package
	Notes    []pkglist.Note
	Unread   []string // the lists of its that don't read (their groups, "" for the common list)
}

// ListPage edits one package list.
type ListPage struct {
	Company accounts.Company
	Next    statements.Next
	Seen    string // what the form names: what the administrator saw last
	Group   string
	Text    string
	Current string // the list as it is now, when it changed while the administrator typed
	Flash   *Flash
	Catalog []CatalogRow // the ready list of packages (requirement 41), by kind
	NotText bool         // the list came with wmanager-sign add-file: nothing is added to it from the catalog
}

// CatalogRow is a package of the catalog, and whether the list names it already.
type CatalogRow struct {
	library.Package
	InList bool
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
	s.render(w, r, f.status(), "state_groups", &ses, Page{Data: p})
}

// names reads a list of groups as typed: separated by commas or spaces, in order.
func names(typed string) []string {
	return strings.FieldsFunc(typed, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n' })
}

// editNext makes an edit of the next state from a form, with the files it names, then goes back to the page;
// what fails is shown on it.
func (s *Server) editNext(w http.ResponseWriter, r *http.Request, ses auth.Session, back string,
	show func(*Flash), edit func(d *verify.StateDraft) error, files ...[]byte) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	_, err := statements.EditNext(r.Context(), s.Store, ses.AccountID, c.ID, r.PostFormValue("seen"), s.draftDefaults(),
		edit, files...)
	s.edited(w, r, c.ID, back, show, err)
}

// edited answers an edit of the next state: its error's flash, or the page back.
func (s *Server) edited(w http.ResponseWriter, r *http.Request, company, back string, show func(*Flash), err error) {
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
	http.Redirect(w, r, "/c/"+company+back, http.StatusSeeOther)
}

// flashOf is what an edit's error says on its page, or nil for one that isn't the administrator's to correct.
func flashOf(err error) *Flash {
	var le *pkglist.Error
	var se *verify.SettingsError
	var inUse *statements.SecretInUse
	switch {
	case err == nil:
		return nil
	case errors.Is(err, statements.ErrChanged):
		return &Flash{Key: "state.changed", Status: http.StatusConflict}
	case errors.Is(err, statements.ErrNoGroup):
		return &Flash{Key: "editor.nogroup"}
	case errors.Is(err, statements.ErrActionBounds):
		return &Flash{Key: "actions.bounds", Status: http.StatusBadRequest}
	case errors.Is(err, statements.ErrNoAction):
		return &Flash{Key: "editor.noitem", Status: http.StatusBadRequest}
	case errors.Is(err, statements.ErrNoNetwork):
		return &Flash{Key: "networks.notinstate", Status: http.StatusBadRequest}
	case errors.Is(err, statements.ErrGroupTaken):
		return &Flash{Key: "editor.grouptaken"}
	case errors.Is(err, statements.ErrNotEnrolled):
		return &Flash{Key: "editor.notenrolled"}
	case errors.Is(err, statements.ErrTooLarge):
		return &Flash{Key: "editor.toolarge"}
	case errors.Is(err, statements.ErrTooManyGroupEdits):
		return &Flash{Key: "editor.toomanygroupedits", Status: http.StatusConflict}
	case errors.Is(err, statements.ErrFileThere):
		return &Flash{Key: "editor.filethere"}
	case errors.Is(err, statements.ErrNotInState):
		return &Flash{Key: "editor.notinstate"}
	case errors.Is(err, statements.ErrNoFolder):
		return &Flash{Key: "editor.nofolder"}
	case errors.Is(err, statements.ErrLastFile):
		return &Flash{Key: "editor.lastfile"}
	case errors.Is(err, statements.ErrNoRoom):
		return &Flash{Key: "editor.noroom"}
	case errors.Is(err, statements.ErrNoMaintenance):
		return &Flash{Key: "maintenance.none", Status: http.StatusConflict}
	case errors.Is(err, statements.ErrNoVersion):
		return &Flash{Key: "version.nogroupversion"}
	case errors.As(err, &le):
		return &Flash{Key: "editor.list." + le.Kind, Args: []any{le.Line, le.Value, le.First}}
	case errors.As(err, &se):
		return settingsFlash(se)
	case errors.Is(err, statements.ErrSecretTaken):
		return &Flash{Key: "editor.secrettaken"}
	case errors.Is(err, statements.ErrNoSecret):
		return &Flash{Key: "editor.nosecret"}
	case errors.Is(err, statements.ErrNoPerson):
		return &Flash{Key: "people.noperson"}
	case errors.Is(err, statements.ErrPersonTaken):
		return &Flash{Key: "people.taken"}
	case errors.As(err, &inUse):
		return &Flash{Key: "editor.secretinuse", Text: inUse.Source}
	case errors.Is(err, verify.ErrStatement):
		return &Flash{Key: "state.problem", Text: err.Error()}
	}
	return nil
}

func (s *Server) newGroup(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showGroups(w, r, ses, f) }
	name := strings.TrimSpace(r.PostFormValue("name"))
	if verify.CheckGroupName(name) != nil {
		show(&Flash{Key: "editor.badgroupname"})
		return
	}
	list := []byte("# The packages of the group " + name + "\n")
	h := sha256.Sum256(list)
	s.editNext(w, r, ses, "/state/groups", show, func(d *verify.StateDraft) error {
		return statements.AddGroup(d, name, hex.EncodeToString(h[:]))
	}, list)
}

func (s *Server) renameGroup(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showGroups(w, r, ses, f) }
	name := strings.TrimSpace(r.PostFormValue("name"))
	if verify.CheckGroupName(name) != nil {
		show(&Flash{Key: "editor.badgroupname"})
		return
	}
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	// Kept with the next state: the rights given by the group's name follow it once the state is signed
	_, err := statements.RenameNextGroup(r.Context(), s.Store, ses.AccountID, c.ID, r.PostFormValue("seen"), s.draftDefaults(),
		r.PostFormValue("group"), name)
	s.edited(w, r, c.ID, "/state/groups", show, err)
}

func (s *Server) removeGroup(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showGroups(w, r, ses, f) }
	if !strings.EqualFold(strings.TrimSpace(r.PostFormValue("confirm")), r.PostFormValue("group")) {
		show(&Flash{Key: "editor.confirmremove"})
		return
	}
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	// Kept with the next state: the rights given by the group's name go once the state is signed
	_, err := statements.RemoveNextGroup(r.Context(), s.Store, ses.AccountID, c.ID, r.PostFormValue("seen"), s.draftDefaults(),
		r.PostFormValue("group"))
	s.edited(w, r, c.ID, "/state/groups", show, err)
}

func (s *Server) setDefaults(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.editNext(w, r, ses, "/state/groups", func(f *Flash) { s.showGroups(w, r, ses, f) }, func(d *verify.StateDraft) error {
		return statements.SetDefaults(d, names(r.PostFormValue("default")), names(r.PostFormValue("default_new")))
	})
}

func (s *Server) setComputer(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	// A computer is added as it enrolled, by its id and name (wmanager-sign asks for its fingerprint, the first 128
	// bits of its id that the installer showed, before it signs it in); read before the edit, which holds its own
	// transaction
	enrolled, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	id, listed := r.PostFormValue("computer"), r.PostFormValue("listed") == "on"
	s.editNext(w, r, ses, "/state/groups", func(f *Flash) { s.showGroups(w, r, ses, f) }, func(d *verify.StateDraft) error {
		name := ""
		if i := slices.IndexFunc(d.Computers, func(dc verify.Computer) bool { return dc.ID == id }); i >= 0 {
			name = d.Computers[i].Name
		} else if listed {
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
	failed := map[string]bool{}
	for _, group := range append([]string{""}, groupNames(n.Draft)...) {
		row := ListRow{Group: group}
		if path, has := statements.ListOf(n.Draft, group); has {
			row.Path = path
			ps, err := s.readList(r, ses, c, n.Draft.Files[path])
			if row.Problem = s.listProblem(r, err); row.Problem != nil {
				failed[strings.ToLower(group)] = true
			} else {
				row.Packages, parsed[strings.ToLower(group)] = len(ps), ps
			}
		}
		p.Lists = append(p.Lists, row)
	}
	st := verify.State{Computers: n.Draft.Computers, Default: n.Draft.Default, DefaultNew: n.Draft.DefaultNew}
	preview := func(name, id string) {
		v := st.ViewOf(id)
		pv := Preview{Name: name, ID: id, Groups: v.Groups}
		var lists []pkglist.List
		if v.Listed {
			lists = append(lists, pkglist.List{Label: statements.CommonList, Packages: parsed[""]})
			if failed[""] {
				pv.Unread = append(pv.Unread, statements.CommonList)
			}
		}
		for _, g := range v.Groups {
			if failed[strings.ToLower(g)] {
				pv.Unread = append(pv.Unread, g)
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

// groupNames are the draft's groups' names.
func groupNames(d verify.StateDraft) []string {
	var out []string
	for _, g := range statements.Groups(d) {
		out = append(out, g.Name)
	}
	return out
}

// listProblem is why a list doesn't read, as the page says it: what the payload refuses in it, or that it came
// with wmanager-sign add-file (not kept as text here); anything else is logged, not shown.
func (s *Server) listProblem(r *http.Request, err error) *Flash {
	var le *pkglist.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &le):
		return flashOf(err)
	case errors.Is(err, statements.ErrNoFile):
		return &Flash{Key: "editor.listnottext"}
	}
	s.Log.Error("reading a package list", "path", redact(r.URL.Path), "err", err)
	return &Flash{Key: "error.internal"}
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

// showList shows a list's editor: what is saved, or the text just typed with what is wrong in it. The form names
// what was seen when the text was typed (so that saving it again doesn't replace a change made since unseen), but
// for a change made meanwhile: then the list as it is now is shown too, and the form names that.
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
	p := ListPage{Company: c, Next: n, Seen: n.Seen, Group: group, Flash: f}
	var now string
	if path, has := statements.ListOf(n.Draft, group); has {
		h, _ := hex.DecodeString(n.Draft.Files[path])
		content, err := statements.File(r.Context(), s.Store, ses.AccountID, c.ID, [32]byte(h))
		switch {
		case errors.Is(err, statements.ErrNoFile): // came with add-file: what is typed replaces it, as said
			p.NotText = true
			if f == nil {
				p.Flash = &Flash{Key: "editor.listnottext", Status: http.StatusOK}
			}
		case err != nil: // not an empty editor whose saving would empty the list
			s.internal(w, r, err)
			return
		}
		now = string(content)
	}
	listed := map[string]bool{}
	if got, err := pkglist.Parse(now); err == nil {
		for _, pk := range got {
			listed[strings.ToLower(pk.Name)] = true
		}
	}
	for _, pk := range library.Packages() {
		p.Catalog = append(p.Catalog, CatalogRow{Package: pk, InList: listed[strings.ToLower(pk.ID)]})
	}
	switch {
	case typed == nil:
		p.Text = now
	case f != nil && f.Key == "state.changed" && now == "":
		p.Text, p.Flash = *typed, &Flash{Key: "state.changed", Status: http.StatusConflict}
	case f != nil && f.Key == "state.changed":
		p.Text, p.Current, p.Flash = *typed, now, &Flash{Key: "editor.listchanged", Status: http.StatusConflict}
	default:
		p.Text, p.Seen = *typed, r.PostFormValue("seen")
	}
	s.render(w, r, p.Flash.status(), "state_list", &ses, Page{Data: p})
}

// addFromCatalog adds a package of the catalog to a list: its line at the end of the list as it is (none when the
// list names it already), in the next state, as an edit of the list.
func (s *Server) addFromCatalog(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	group := r.PostFormValue("group")
	show := func(f *Flash) { s.showList(w, r, ses, group, nil, f) }
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	pk, ok := library.PackageOf(r.PostFormValue("package"))
	if !ok {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	text := ""
	if path, has := statements.ListOf(n.Draft, group); has {
		h, _ := hex.DecodeString(n.Draft.Files[path])
		content, err := statements.File(r.Context(), s.Store, ses.AccountID, c.ID, [32]byte(h))
		if errors.Is(err, statements.ErrNoFile) { // came with add-file: not replaced by one line
			show(&Flash{Key: "editor.listnottext", Status: http.StatusConflict})
			return
		}
		if err != nil {
			s.internal(w, r, err)
			return
		}
		text = string(content)
	}
	got, err := pkglist.Parse(text)
	if err != nil {
		show(flashOf(err)) // a list that doesn't read: corrected in its editor first
		return
	}
	back := "/state/list?group=" + url.QueryEscape(group)
	if slices.ContainsFunc(got, func(x pkglist.Package) bool { return strings.EqualFold(x.Name, pk.ID) }) {
		http.Redirect(w, r, "/c/"+c.ID+back, http.StatusSeeOther)
		return
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	text += pk.Line + "\n"
	h := sha256.Sum256([]byte(text))
	s.editNext(w, r, ses, back, show, func(d *verify.StateDraft) error {
		return statements.SetList(d, group, hex.EncodeToString(h[:]))
	}, []byte(text))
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
	h := sha256.Sum256([]byte(text))
	s.editNext(w, r, ses, "/state/lists", show, func(d *verify.StateDraft) error {
		return statements.SetList(d, group, hex.EncodeToString(h[:]))
	}, []byte(text))
}
