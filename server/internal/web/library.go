package web

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The library in the panel (stage 4a-4, docs/state.md): the items of this release's library (built in, package
// library), each copied into a group at its place, its settings then edited in the copy.
// A group's copies are found by their first line, with their revision: one older than the library's is said so.

// LibraryPage is the library, for one group.
type LibraryPage struct {
	Company accounts.Company
	Next    statements.Next
	Group   string
	Items   []LibraryRow
	Flash   *Flash
}

// LibraryRow is an item, and the group's copy of it if it has one.
type LibraryRow struct {
	library.Item
	Copy     string // its path, "" for none
	Revision int    // the copy's
	Form     string // the page that makes its copies, for an item a group may have several of (wifi)
}

// forms are the items a page of their own makes copies of, one per network (v1.1, requirement 39), by the page.
var forms = map[string]string{"wifi": "/state/wifi", "vpn-windows": "/state/vpn", "vpn-wireguard": "/state/vpn", "vpn-openvpn": "/state/vpn"}

func (s *Server) libraryPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showLibrary(w, r, ses, r.URL.Query().Get("group"), nil)
}

func (s *Server) showLibrary(w http.ResponseWriter, r *http.Request, ses auth.Session, group string, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	g, ok := groupOf(n.Draft, group)
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	copies, err := s.copies(r, ses, c, n.Draft, g)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p := LibraryPage{Company: c, Next: n, Group: g, Flash: f}
	for _, it := range library.Items() {
		if it.Kind == "action" || it.Kind == "once" { // the state's actions approved in advance, a single job's: not a group's file
			continue
		}
		row := LibraryRow{Item: it, Form: forms[it.Name]}
		if cp, ok := copies[strings.ToLower(it.Name)]; ok && row.Form == "" {
			row.Copy, row.Revision = cp.path, cp.revision
		}
		p.Items = append(p.Items, row)
	}
	s.render(w, r, f.status(), "state_library", &ses, Page{Data: p})
}

type libraryCopy struct {
	path     string
	revision int
}

// copies are a group's copies of library items, by the item's name in lower case: its scripts read at once.
func (s *Server) copies(r *http.Request, ses auth.Session, c accounts.Company, d verify.StateDraft, group string) (map[string]libraryCopy, error) {
	var scripts []statements.ScriptFile
	var hashes [][32]byte
	for _, f := range statements.GroupFiles(d, group) {
		if h, err := hex.DecodeString(d.Files[f.Path]); f.Folder != "" && err == nil && len(h) == 32 {
			scripts, hashes = append(scripts, f), append(hashes, [32]byte(h))
		}
	}
	contents, err := statements.Files(r.Context(), s.Store, ses.AccountID, c.ID, hashes)
	if err != nil {
		return nil, err
	}
	out := map[string]libraryCopy{}
	for i, f := range scripts {
		if name, rev, _, ok := library.Header(contents[hashes[i]]); ok {
			out[strings.ToLower(name)] = libraryCopy{path: f.Path, revision: rev}
		}
	}
	return out, nil
}

// addLibrary copies an item into a group: once (a copy of it there, of any revision, refuses it), as UTF-8 with a
// BOM and CRLF line ends, at its place in the group.
func (s *Server) addLibrary(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	group := r.PostFormValue("group")
	show := func(f *Flash) { s.showLibrary(w, r, ses, group, f) }
	it, ok := library.Find(r.PostFormValue("name"))
	if !ok || forms[it.Name] != "" || it.Kind == "action" || it.Kind == "once" { // one of those its page makes, or not a group's
		show(&Flash{Key: "editor.noitem"})
		return
	}
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	copies, err := s.copies(r, ses, c, n.Draft, group)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if _, there := copies[strings.ToLower(it.Name)]; there {
		show(&Flash{Key: "editor.hasitem"})
		return
	}
	h := sha256.Sum256(it.Text)
	s.editNext(w, r, ses, "/state/library?group="+url.QueryEscape(group), show, func(d *verify.StateDraft) error {
		p, err := statements.LibraryPath(*d, group, it.Kind, r.PostFormValue("every"), it.Name, it.Folder)
		if err != nil {
			return err
		}
		return statements.SetFile(d, group, p, hex.EncodeToString(h[:]), true)
	}, it.Text)
}
