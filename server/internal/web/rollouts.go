package web

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/lechup/wmanager/internal/pkglist"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// Staged rollouts (v1.1, requirement 32; docs/v1.1.md, decided 2026-12-02): each package of the lists, what each list
// says of it and the versions the computers taking that line have (their inventories' Chocolatey packages); "promote"
// pins a group's version in the common list, in the next state, signed as always: the group's own version, or, for a
// group's line without one, the version most of its computers have; the group's line stays.

// RolloutsPage is the versions of the packages per list, for an administrator.
type RolloutsPage struct {
	Company accounts.Company
	Next    statements.Next
	Rows    []RolloutRow
	Unread  []string // the lists that don't read ("" the common one): fixed in their editors first
	// Known is how many of the computers report their packages; Computers how many there are (the state's, and
	// those enrolled it doesn't list yet, which take the groups for new computers)
	Known, Computers int
	Flash            *Flash
}

// RolloutRow is a package: the common list's line and the groups' that name it.
type RolloutRow struct {
	Package string
	Common  *RolloutLine // nil: the common list doesn't name it
	Groups  []RolloutLine
}

// RolloutLine is a list's line of a package and its computers: those that take this line (for a group's, those of
// the group whose first group naming the package it is; for the common list's, those of none of them).
type RolloutLine struct {
	Group   string // "" the common list
	Entry   pkglist.Package
	Runs    []VersionCount // the versions they have, most computers first ("" none: not installed)
	Unknown int            // those whose packages aren't known (no report giving them)
	// Promote is the version promoting the group's line pins in the common list ("": none to promote, NoRuns when no
	// computer of a line without a version has it); Same: the common list pins it already
	Promote      string
	NoRuns, Same bool
}

// VersionCount is a version and how many computers have it.
type VersionCount struct {
	Version   string
	Computers int
}

// rollouts are the rows of the page: the packages of the lists (by group in lower case, "" the common one; unread
// those that don't read), the computers (the state's view of each) and their packages (by computer id; a computer
// not in it unknown). A computer one of whose lists doesn't read isn't counted: the payload takes none of its content.
func rollouts(st verify.State, ids []string, lists map[string][]pkglist.Package, unread map[string]bool, groups []string,
	have map[string]map[string]string) []RolloutRow {
	type key struct{ pkg, list string } // lower case
	runs := map[key]map[string]int{}
	unknown := map[key]int{}
	for _, id := range ids {
		v := st.ViewOf(id)
		if v.Listed && unread[""] || slices.ContainsFunc(v.Groups, func(g string) bool { return unread[strings.ToLower(g)] }) {
			continue
		}
		taken := map[string]string{} // package → the list whose line it takes (Merge's: the first group, else common)
		for _, g := range v.Groups {
			for _, p := range lists[strings.ToLower(g)] {
				if _, ok := taken[strings.ToLower(p.Name)]; !ok {
					taken[strings.ToLower(p.Name)] = strings.ToLower(g)
				}
			}
		}
		if v.Listed {
			for _, p := range lists[""] {
				if _, ok := taken[strings.ToLower(p.Name)]; !ok {
					taken[strings.ToLower(p.Name)] = ""
				}
			}
		}
		pk, known := have[id]
		for name, list := range taken {
			k := key{name, list}
			if !known {
				unknown[k]++
				continue
			}
			if runs[k] == nil {
				runs[k] = map[string]int{}
			}
			runs[k][pk[name]]++
		}
	}
	line := func(group string, p pkglist.Package) RolloutLine {
		k := key{strings.ToLower(p.Name), strings.ToLower(group)}
		l := RolloutLine{Group: group, Entry: p, Unknown: unknown[k]}
		for v, n := range runs[k] {
			l.Runs = append(l.Runs, VersionCount{v, n})
		}
		slices.SortFunc(l.Runs, func(a, b VersionCount) int {
			return cmp.Or(cmp.Compare(b.Computers, a.Computers), inventory.CompareVersions(b.Version, a.Version))
		})
		return l
	}
	byName := map[string]*RolloutRow{}
	var out []*RolloutRow
	row := func(name string) *RolloutRow {
		if r, ok := byName[strings.ToLower(name)]; ok {
			return r
		}
		r := &RolloutRow{Package: name}
		byName[strings.ToLower(name)] = r
		out = append(out, r)
		return r
	}
	for _, p := range lists[""] {
		l := line("", p)
		row(p.Name).Common = &l
	}
	for _, g := range groups {
		for _, p := range lists[strings.ToLower(g)] {
			r := row(p.Name)
			l := line(g, p)
			switch {
			case p.Pinned:
				l.Promote = p.Version
			default: // the version most of its computers have (not "not installed", nor one a line can't pin); of as many, the newest
				if i := slices.IndexFunc(l.Runs, func(v VersionCount) bool { return pkglist.ValidVersion(v.Version) }); i >= 0 {
					l.Promote = l.Runs[i].Version
				} else {
					l.NoRuns = true
				}
			}
			l.Same = l.Promote != "" && r.Common != nil && r.Common.Entry.Pinned && strings.EqualFold(r.Common.Entry.Version, l.Promote)
			r.Groups = append(r.Groups, l)
		}
	}
	slices.SortFunc(out, func(a, b *RolloutRow) int {
		return strings.Compare(strings.ToLower(a.Package), strings.ToLower(b.Package))
	})
	rows := make([]RolloutRow, len(out))
	for i, r := range out {
		rows[i] = *r
	}
	return rows
}

// rolloutsOf is the page's data for the next state: its lists read (the text of each, by group in lower case), the
// computers' packages, the rows.
func (s *Server) rolloutsOf(r *http.Request, ses auth.Session, c accounts.Company, n statements.Next) (RolloutsPage, map[string]string, error) {
	p := RolloutsPage{Company: c, Next: n}
	lists := map[string][]pkglist.Package{}
	texts := map[string]string{}
	unread := map[string]bool{}
	groups := groupNames(n.Draft)
	for _, group := range append([]string{""}, groups...) {
		path, has := statements.ListOf(n.Draft, group)
		if !has {
			continue
		}
		h, _ := hex.DecodeString(n.Draft.Files[path])
		content, err := statements.File(r.Context(), s.Store, ses.AccountID, c.ID, [32]byte(h))
		if errors.Is(err, statements.ErrNoFile) { // came with add-file: not kept as text, so not changed here
			p.Unread, unread[strings.ToLower(group)] = append(p.Unread, group), true
			continue
		}
		if err != nil {
			return p, nil, err
		}
		got, err := pkglist.Parse(string(content))
		if err != nil {
			p.Unread, unread[strings.ToLower(group)] = append(p.Unread, group), true
			continue
		}
		lists[strings.ToLower(group)], texts[strings.ToLower(group)] = got, string(content)
	}
	have, err := inventory.Packages(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		return p, nil, err
	}
	enrolled, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		return p, nil, err
	}
	var ids []string
	for _, dc := range n.Draft.Computers {
		ids = append(ids, dc.ID)
	}
	for _, e := range enrolled { // not in the state yet: the groups for new computers
		if !slices.Contains(ids, e.ID) {
			ids = append(ids, e.ID)
		}
	}
	for _, id := range ids {
		if _, ok := have[id]; ok {
			p.Known++
		}
	}
	p.Computers = len(ids)
	st := verify.State{Computers: n.Draft.Computers, Default: n.Draft.Default, DefaultNew: n.Draft.DefaultNew}
	p.Rows = rollouts(st, ids, lists, unread, groups, have)
	return p, texts, nil
}

func (s *Server) rolloutsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showRollouts(w, r, ses, nil)
}

func (s *Server) showRollouts(w http.ResponseWriter, r *http.Request, ses auth.Session, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	p, _, err := s.rolloutsOf(r, ses, c, n)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Flash = f
	s.render(w, r, f.status(), "state_rollouts", &ses, Page{Data: p})
}

// promote pins a group's version of a package in the common list: its line's version changed, or, when the common
// list doesn't name it, the group's line added to it with that version. The version is the one the page showed: one
// changed since (a list edited, reports come) is shown again rather than pinned unseen.
func (s *Server) promote(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showRollouts(w, r, ses, f) }
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	p, texts, err := s.rolloutsOf(r, ses, c, n)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	group, name, version := r.PostFormValue("group"), r.PostFormValue("package"), r.PostFormValue("version")
	var row *RolloutRow
	var line *RolloutLine
	for i := range p.Rows {
		if strings.EqualFold(p.Rows[i].Package, name) {
			row = &p.Rows[i]
			for j := range row.Groups {
				if strings.EqualFold(row.Groups[j].Group, group) {
					line = &row.Groups[j]
				}
			}
		}
	}
	switch {
	case group == "" || name == "":
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	case line == nil: // the group's line gone, or its list not read, since the page was shown
		show(&Flash{Key: "rollouts.changed", Status: http.StatusConflict})
		return
	case slices.Contains(p.Unread, ""):
		show(&Flash{Key: "rollouts.commonunread", Status: http.StatusConflict})
		return
	case line.Promote == "" || line.Promote != version:
		show(&Flash{Key: "rollouts.changed", Status: http.StatusConflict})
		return
	case line.Same:
		http.Redirect(w, r, "/c/"+c.ID+"/state/rollouts", http.StatusSeeOther)
		return
	}
	text := texts[""]
	if row.Common != nil {
		if text, err = pkglist.SetVersion(text, line.Entry.Name, version); err != nil {
			show(&Flash{Key: "rollouts.noedit", Status: http.StatusConflict})
			return
		}
	} else { // the group's line, with the version, at the common list's end
		added, err := pkglist.SetVersion(pkglist.Line(texts[strings.ToLower(line.Group)], line.Entry.Name)+"\n", line.Entry.Name, version)
		if err != nil {
			show(&Flash{Key: "rollouts.noeditgroup", Status: http.StatusConflict})
			return
		}
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += added
	}
	h := sha256.Sum256([]byte(text))
	s.editNext(w, r, ses, "/state/rollouts", show, func(d *verify.StateDraft) error {
		return statements.SetList(d, "", hex.EncodeToString(h[:]))
	}, []byte(text))
}
