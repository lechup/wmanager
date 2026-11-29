package web

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lechup/wmanager/internal/scriptlines"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The scripts' editor (stage 4a-3, docs/state.md): a group's scripts, jobs, sign-in, startup and event scripts, by
// their folder, each with what its comment lines say (read as the payload reads them, internal/scriptlines), and its
// other files. A script is saved as Windows PowerShell 5.1 reads one: UTF-8 with a BOM, CRLF line ends.

// ScriptsPage is a group's files.
type ScriptsPage struct {
	Company accounts.Company
	Next    statements.Next
	Group   string
	Files   []ScriptRow
	Folders []string
	Flash   *Flash
}

// ScriptRow is a file of the group, with what it does.
type ScriptRow struct {
	statements.ScriptFile
	Info    ScriptInfo
	Problem *Flash
}

// ScriptInfo is what a script's comment lines say.
type ScriptInfo struct {
	RunAs   string
	Secrets []string
	Missing []string // its secrets the state doesn't have
	At      *scriptlines.At
	Events  *scriptlines.Events
}

// ScriptPage edits one script.
type ScriptPage struct {
	Company accounts.Company
	Next    statements.Next
	Seen    string
	Group   string
	Path    string // "" for a new one
	Folder  string
	Name    string
	Text    string
	Current string // the script as it is now, when it changed while the administrator typed
	Info    *ScriptInfo
	Folders []string
	Flash   *Flash
}

// errNotUTF8 is a script that isn't UTF-8 (one in UTF-16, say): the editor doesn't show it as text.
var errNotUTF8 = &scriptlines.Error{Kind: "not_utf8"}

// readScript is a script of the draft as text (no BOM, LF line ends), by its hash; errNotUTF8 when it isn't UTF-8.
func (s *Server) readScript(r *http.Request, ses auth.Session, c accounts.Company, hash string) (string, error) {
	h, err := hex.DecodeString(hash)
	if err != nil || len(h) != 32 {
		return "", verify.ErrStatement
	}
	content, err := statements.File(r.Context(), s.Store, ses.AccountID, c.ID, [32]byte(h))
	if err != nil {
		return "", err
	}
	if !utf8.Valid(content) {
		return "", errNotUTF8
	}
	return strings.ReplaceAll(strings.TrimPrefix(string(content), "\ufeff"), "\r\n", "\n"), nil
}

// scriptInfo reads a script's comment lines as the payload does for its folder: the secrets of every script, who a
// script or job runs as, a job's time, an event script's events.
func scriptInfo(text, folder string, secrets []string) (*ScriptInfo, error) {
	var in ScriptInfo
	var err error
	if in.Secrets, err = scriptlines.Secrets(text); err != nil {
		return nil, err
	}
	for _, n := range in.Secrets {
		if !slices.ContainsFunc(secrets, func(s string) bool { return strings.EqualFold(s, n) }) {
			in.Missing = append(in.Missing, n)
		}
	}
	if folder == "scripts" || strings.HasPrefix(folder, "jobs/") {
		if in.RunAs, err = scriptlines.RunAs(text); err != nil {
			return nil, err
		}
	}
	if every, ok := strings.CutPrefix(folder, "jobs/"); ok {
		if in.At, err = scriptlines.JobAt(text, every); err != nil {
			return nil, err
		}
	}
	if folder == "events" {
		if in.Events, err = scriptlines.EventSpecs(text); err != nil {
			return nil, err
		}
	}
	return &in, nil
}

// scriptProblem is why a script can't be read, as the page says it: not UTF-8, or come with wmanager-sign
// add-file (not kept as text here); anything else is logged, not shown.
func (s *Server) scriptProblem(r *http.Request, err error) *Flash {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errNotUTF8):
		return lineFlash(err)
	case errors.Is(err, statements.ErrNoFile):
		return &Flash{Key: "editor.scriptnottext"}
	}
	s.Log.Error("reading a script", "path", redact(r.URL.Path), "err", err)
	return &Flash{Key: "error.internal"}
}

// withValue are the comment lines' errors whose message names the value (empty too).
var withValue = map[string]bool{"secret_name_bad": true, "run_as_bad": true, "at_bad": true, "at_weekly_day": true,
	"event_bad": true, "event_twice": true, "event_gap_bad": true, "not_ascii": true}

// lineFlash is what a comment line's error says on a page.
func lineFlash(err error) *Flash {
	var le *scriptlines.Error
	if errors.As(err, &le) {
		f := &Flash{Key: "editor.line." + le.Kind}
		if withValue[le.Kind] { // the messages without one take none
			f.Args = []any{le.Value, "", ""}
		}
		return f
	}
	return nil
}

func (s *Server) scriptsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showScripts(w, r, ses, r.URL.Query().Get("group"), nil)
}

func (s *Server) showScripts(w http.ResponseWriter, r *http.Request, ses auth.Session, group string, f *Flash) {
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
	p := ScriptsPage{Company: c, Next: n, Group: g, Folders: statements.Folders, Flash: f}
	for _, file := range statements.GroupFiles(n.Draft, g) {
		row := ScriptRow{ScriptFile: file}
		if file.Folder != "" {
			text, err := s.readScript(r, ses, c, n.Draft.Files[file.Path])
			if row.Problem = s.scriptProblem(r, err); row.Problem == nil {
				in, err := scriptInfo(text, file.Folder, n.Draft.Secrets)
				if row.Problem = lineFlash(err); in != nil {
					row.Info = *in
				}
			}
		}
		p.Files = append(p.Files, row)
	}
	s.render(w, r, f.status(), "state_scripts", &ses, Page{Data: p})
}

// groupOf is a group of the draft by its name, regardless of case, as the draft writes it.
func groupOf(d verify.StateDraft, name string) (string, bool) {
	for _, g := range statements.Groups(d) {
		if strings.EqualFold(g.Name, name) {
			return g.Name, true
		}
	}
	return "", false
}

func (s *Server) scriptPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	q := r.URL.Query()
	s.showScript(w, r, ses, q.Get("group"), q.Get("path"), q.Get("folder"), "", nil, nil)
}

// showScript shows a script's editor: what is saved, or what was just typed with what is wrong in it, as the list's
// editor does (the form names what was seen when it was typed, but after a change made meanwhile).
func (s *Server) showScript(w http.ResponseWriter, r *http.Request, ses auth.Session, group, path, folder, name string,
	typed *string, f *Flash) {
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
	if !slices.Contains(statements.Folders, folder) {
		folder = "scripts"
	}
	p := ScriptPage{Company: c, Next: n, Seen: n.Seen, Group: g, Folder: folder, Name: name, Folders: statements.Folders, Flash: f}
	now := ""
	if path != "" {
		file := slices.IndexFunc(statements.GroupFiles(n.Draft, g), func(sf statements.ScriptFile) bool {
			return sf.Path == path && sf.Folder != "" // the scripts only: a payload file isn't edited here
		})
		switch {
		case file < 0 && typed == nil:
			s.fail(w, r, http.StatusNotFound, "error.notfound")
			return
		case file < 0: // removed meanwhile: what was typed can be saved as a new one
			p.Folder, p.Name = statements.FolderOf(path), path[strings.LastIndexByte(path, '/')+1:]
			if p.Folder == "" {
				p.Folder = "scripts"
			}
		default:
			sf := statements.GroupFiles(n.Draft, g)[file]
			p.Path, p.Folder, p.Name = sf.Path, sf.Folder, sf.Name
			text, err := s.readScript(r, ses, c, n.Draft.Files[sf.Path])
			switch {
			case errors.Is(err, statements.ErrNoFile):
				if f == nil {
					p.Flash = &Flash{Key: "editor.scriptnottext", Status: http.StatusOK}
				}
			case errors.Is(err, errNotUTF8):
				if f == nil { // shown empty, as the page says: what is typed and saved replaces it
					p.Flash = &Flash{Key: "editor.scriptnotutf8", Status: http.StatusOK}
				}
			case err != nil:
				s.internal(w, r, err)
				return
			}
			now = text
		}
	}
	switch {
	case typed == nil:
		p.Text = now
	case f != nil && f.Key == "state.changed" && now == "":
		p.Text, p.Flash = *typed, &Flash{Key: "state.changed", Status: http.StatusConflict}
	case f != nil && f.Key == "state.changed":
		p.Text, p.Current, p.Flash = *typed, now, &Flash{Key: "editor.scriptchanged", Status: http.StatusConflict}
	default:
		p.Text, p.Seen = *typed, r.PostFormValue("seen")
	}
	if p.Flash == nil && p.Path != "" {
		p.Info, _ = scriptInfo(p.Text, p.Folder, n.Draft.Secrets)
	}
	s.render(w, r, p.Flash.status(), "state_script", &ses, Page{Data: p})
}

var scriptName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.ps1$`)

// saveScript saves a script as typed once its comment lines read as the payload reads them, as Windows PowerShell
// 5.1 reads a script: UTF-8 with a BOM, CRLF line ends, the last line ended too.
func (s *Server) saveScript(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	group, path := r.PostFormValue("group"), r.PostFormValue("path")
	folder, name := r.PostFormValue("folder"), strings.TrimSpace(r.PostFormValue("name"))
	text := strings.ReplaceAll(strings.TrimPrefix(r.PostFormValue("text"), "\ufeff"), "\r\n", "\n")
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	show := func(f *Flash) { s.showScript(w, r, ses, group, path, folder, name, &text, f) }
	create := path == ""
	if create {
		if !scriptName.MatchString(name) {
			show(&Flash{Key: "editor.badscriptname"})
			return
		}
		if !slices.Contains(statements.Folders, folder) {
			show(&Flash{Key: "editor.nofolder"})
			return
		}
	} else if folder = statements.FolderOf(path); folder == "" {
		show(&Flash{Key: "editor.nofolder"})
		return
	}
	if _, err := scriptInfo(text, folder, nil); err != nil {
		show(lineFlash(err))
		return
	}
	content := append([]byte("\ufeff"), strings.ReplaceAll(text, "\n", "\r\n")...)
	h := sha256.Sum256(content)
	s.editNext(w, r, ses, "/state/scripts?group="+url.QueryEscape(group), show, func(d *verify.StateDraft) error {
		p := path
		if create {
			var err error
			if p, err = statements.ScriptPath(*d, group, folder, name); err != nil {
				return err
			}
		}
		return statements.SetFile(d, group, p, hex.EncodeToString(h[:]), create)
	}, content)
}

func (s *Server) removeScript(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	group, path := r.PostFormValue("group"), r.PostFormValue("path")
	show := func(f *Flash) { s.showScripts(w, r, ses, group, f) }
	if !strings.EqualFold(strings.TrimSpace(r.PostFormValue("confirm")), path[strings.LastIndexByte(path, '/')+1:]) {
		show(&Flash{Key: "editor.confirmremovefile"})
		return
	}
	s.editNext(w, r, ses, "/state/scripts?group="+url.QueryEscape(group), show, func(d *verify.StateDraft) error {
		return statements.RemoveFile(d, group, path)
	})
}
