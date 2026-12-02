package web

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// A group's Wi-Fi networks (v1.1, requirement 39; docs/v1.1.md, decided 2026-12-02: the panel's editor): a form that
// writes the group's copies of the library's `wifi`, one per network, its settings filled from the fields and its
// secrets line naming the secrets it uses (their values typed in wmanager-sign, never here). A copy changed by hand
// otherwise (or of another revision) is shown, not edited here: its script's editor is. Removing one removes its
// profile from the computers (the payload's cleanup, lib\Profiles.ps1).

// The form's choices.
var (
	wifiSecurities = []string{"WPA2-Personal", "WPA3-Personal", "WPA2-Enterprise", "WPA3-Enterprise"}
	wifiEaps       = []string{"PEAP", "TLS"}
	wifiSignIns    = []string{"user", "computer", "login"}
)

// WifiForm is a network's settings as the form has them.
type WifiForm struct {
	Path, Ssid, Security, PasswordSecret, Eap, SignIn, LoginUser, LoginPassword, ServerNames, RootCaFile, PfxFile, PfxSecret string
	Hidden, Auto                                                                                                             bool
}

// Enterprise says whether the network signs in through RADIUS.
func (f WifiForm) Enterprise() bool { return strings.HasSuffix(f.Security, "-Enterprise") }

// WifiNetwork is a copy of the item in the group.
type WifiNetwork struct {
	Path     string
	Name     string // its file's name (typed to remove it)
	Revision int
	Form     WifiForm // its settings, when Editable
	Editable bool     // the item with its settings and secrets, nothing else changed, of this release's revision
	Older    bool     // of another revision than this release's: its script's editor edits it
}

// WifiPage is a group's networks, the form (Form.Path "" for a new one) and its choices.
type WifiPage struct {
	Company                   accounts.Company
	Next                      statements.Next
	Group                     string
	Networks                  []WifiNetwork
	Form                      WifiForm
	Secrets, Certs, Pfxs      []string // the state's secrets' names; the group's .cer and .pfx files
	Securities, Eaps, SignIns []string
	Flash                     *Flash
}

// wifiItem is the library's item.
func wifiItem() library.Item {
	it, _ := library.Find("wifi")
	return it
}

// wifiFormOf is a copy's settings as the form's, and whether the form writes it as it is.
func wifiFormOf(path string, text []byte) (WifiForm, bool) {
	f := WifiForm{Path: path}
	got, err := library.Settings(text)
	if err != nil {
		return f, false
	}
	str := map[string]*string{"Ssid": &f.Ssid, "Security": &f.Security, "PasswordSecret": &f.PasswordSecret, "Eap": &f.Eap,
		"PeapSignIn": &f.SignIn, "LoginUserSecret": &f.LoginUser, "LoginPasswordSecret": &f.LoginPassword, "ServerNames": &f.ServerNames, "RootCaFile": &f.RootCaFile, "PfxFile": &f.PfxFile,
		"PfxPasswordSecret": &f.PfxSecret}
	boolean := map[string]*bool{"Hidden": &f.Hidden, "AutoConnect": &f.Auto}
	for _, s := range got {
		if p, ok := str[s.Name]; ok {
			v, ok := library.Unquote(s.Value)
			if !ok {
				return f, false
			}
			*p = v
		} else if p, ok := boolean[s.Name]; ok {
			*p = s.Value == "$true"
		}
	}
	it := wifiItem()
	_, rev, _, _ := library.Header(text)
	want, err := wifiText(f)
	return f, err == nil && rev == it.Revision && string(want) == string(text)
}

// normal is the form with what its kind of network doesn't use set to fixed values (the item's defaults, but the
// password's secret: none), so a network's copy is one text whatever was typed in fields it hides.
func normal(f WifiForm) WifiForm {
	f.ServerNames = strings.TrimSpace(f.ServerNames)
	if !f.Enterprise() {
		f.Eap, f.SignIn, f.ServerNames, f.RootCaFile, f.PfxFile, f.PfxSecret = "PEAP", "user", "", "", "", ""
		f.LoginUser, f.LoginPassword = "", ""
		return f
	}
	f.PasswordSecret = ""
	if f.Eap == "TLS" {
		f.SignIn = "user"
	} else {
		f.PfxFile, f.PfxSecret = "", ""
	}
	if f.Eap != "PEAP" || f.SignIn != "login" {
		f.LoginUser, f.LoginPassword = "", ""
	}
	return f
}

// wifiText is the copy the form writes: the item with the network's settings and the secrets it uses.
func wifiText(f WifiForm) ([]byte, error) {
	q := library.Quote
	values := map[string]string{"Ssid": q(f.Ssid), "Security": q(f.Security), "PasswordSecret": q(f.PasswordSecret),
		"Eap": q(f.Eap), "PeapSignIn": q(f.SignIn), "LoginUserSecret": q(f.LoginUser), "LoginPasswordSecret": q(f.LoginPassword),
		"ServerNames": q(f.ServerNames), "RootCaFile": q(f.RootCaFile),
		"PfxFile": q(f.PfxFile), "PfxPasswordSecret": q(f.PfxSecret), "Hidden": library.Bool(f.Hidden),
		"AutoConnect": library.Bool(f.Auto)}
	var secrets []string
	switch {
	case !f.Enterprise():
		secrets = []string{f.PasswordSecret}
	case f.Eap == "TLS":
		secrets = []string{f.PfxSecret}
	case f.SignIn == "login":
		secrets = []string{f.LoginUser, f.LoginPassword}
	}
	return library.WithSettings(wifiItem().Text, values, secrets)
}

// serverNames are the RADIUS server's names as its certificate may have them: host names (a * in one), separated.
var serverNames = regexp.MustCompile(`^[A-Za-z0-9*.-]+([;, ]+[A-Za-z0-9*.-]+)*$`)

// spelling is a name of a list as the list writes it (the state's own, regardless of ASCII case; "" none).
func spelling(list []string, v string) string {
	for _, x := range list {
		if v != "" && strings.EqualFold(x, v) && strings.ToLower(x) == strings.ToLower(v) { // not a Kelvin sign for k
			return x
		}
	}
	return ""
}

// checkWifi is what is wrong with a network's settings, as the page says it ("" nothing): what the item checks again
// on the computer, and what only the state tells (the secrets and the group's files it names, a name taken). The
// names it takes are written as the state spells them.
func checkWifi(f *WifiForm, secrets, certs, pfxs []string, others []WifiNetwork) string {
	has := func(list []string, v *string) bool {
		*v = spelling(list, *v)
		return *v != ""
	}
	switch n := len(f.Ssid); {
	case n < 1 || n > 32 || strings.ContainsFunc(f.Ssid, func(r rune) bool { return r == '"' || unicode.IsControl(r) }):
		return "wifi.badssid"
	case !slices.Contains(wifiSecurities, f.Security), f.Enterprise() && !slices.Contains(wifiEaps, f.Eap),
		f.Enterprise() && f.Eap == "PEAP" && !slices.Contains(wifiSignIns, f.SignIn):
		return "error.badinput"
	case !f.Enterprise() && !has(secrets, &f.PasswordSecret):
		return "wifi.nosecret"
	case f.Enterprise() && !serverNames.MatchString(f.ServerNames):
		return "wifi.noserver"
	case f.Enterprise() && !has(certs, &f.RootCaFile):
		return "wifi.nocert"
	case f.Enterprise() && f.Eap == "TLS" && !has(pfxs, &f.PfxFile):
		return "wifi.nopfx"
	case f.Enterprise() && f.Eap == "TLS" && !has(secrets, &f.PfxSecret):
		return "wifi.nosecret"
	case f.Enterprise() && f.Eap == "PEAP" && f.SignIn == "login" && (!has(secrets, &f.LoginUser) || !has(secrets, &f.LoginPassword)):
		return "wifi.nologin"
	}
	for _, o := range others {
		if o.Path != f.Path && strings.EqualFold(o.Form.Ssid, f.Ssid) {
			return "wifi.taken"
		}
	}
	return ""
}

// wifiOf is the page's data for a group of the next state: its networks, the choices.
func (s *Server) wifiOf(r *http.Request, ses auth.Session, c accounts.Company, n statements.Next, group string) (WifiPage, error) {
	p := WifiPage{Company: c, Next: n, Group: group, Secrets: n.Draft.Secrets, Securities: wifiSecurities, Eaps: wifiEaps,
		SignIns: wifiSignIns}
	var scripts []statements.ScriptFile
	var hashes [][32]byte
	for _, f := range statements.GroupFiles(n.Draft, group) {
		lower := strings.ToLower(f.Name)
		switch {
		case f.Folder == "" && strings.Count(f.Path, "/") == 2 && strings.HasSuffix(lower, ".cer"): // in the group's folder itself
			p.Certs = append(p.Certs, f.Name)
		case f.Folder == "" && strings.Count(f.Path, "/") == 2 && strings.HasSuffix(lower, ".pfx"):
			p.Pfxs = append(p.Pfxs, f.Name)
		case strings.EqualFold(f.Folder, "scripts"):
			if h, err := hex.DecodeString(n.Draft.Files[f.Path]); err == nil && len(h) == 32 {
				scripts, hashes = append(scripts, f), append(hashes, [32]byte(h))
			}
		}
	}
	contents, err := statements.Files(r.Context(), s.Store, ses.AccountID, c.ID, hashes)
	if err != nil {
		return p, err
	}
	for i, f := range scripts {
		name, rev, _, ok := library.Header(contents[hashes[i]])
		if !ok || !strings.EqualFold(name, "wifi") {
			continue
		}
		form, editable := wifiFormOf(f.Path, contents[hashes[i]])
		p.Networks = append(p.Networks, WifiNetwork{Path: f.Path, Name: f.Name, Revision: rev, Form: form, Editable: editable,
			Older: rev != wifiItem().Revision})
	}
	return p, nil
}

func (s *Server) wifiPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	q := r.URL.Query()
	s.showWifi(w, r, ses, q.Get("group"), q.Get("path"), nil, nil)
}

// showWifi shows the page: the network of path in the form (none: a new one), or the form as typed.
func (s *Server) showWifi(w http.ResponseWriter, r *http.Request, ses auth.Session, group, path string, typed *WifiForm, f *Flash) {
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
	p, err := s.wifiOf(r, ses, c, n, g)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Flash = f
	switch {
	case typed != nil:
		p.Form = *typed
	case path != "":
		i := slices.IndexFunc(p.Networks, func(x WifiNetwork) bool { return x.Path == path && x.Editable })
		if i < 0 {
			s.fail(w, r, http.StatusNotFound, "error.notfound")
			return
		}
		p.Form = p.Networks[i].Form
	default:
		p.Form = normal(WifiForm{Security: "WPA2-Personal", Auto: true})
	}
	s.render(w, r, f.status(), "state_wifi", &ses, Page{Data: p})
}

// saveWifi writes a network's copy: a new one at the group's next number in scripts, or the one edited in place.
func (s *Server) saveWifi(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	group := r.PostFormValue("group")
	f := normal(WifiForm{Path: r.PostFormValue("path"), Ssid: r.PostFormValue("ssid"), Security: r.PostFormValue("security"),
		PasswordSecret: r.PostFormValue("password_secret"), Eap: r.PostFormValue("eap"), SignIn: r.PostFormValue("signin"),
		LoginUser: r.PostFormValue("login_user"), LoginPassword: r.PostFormValue("login_password"),
		ServerNames: r.PostFormValue("server_names"), RootCaFile: r.PostFormValue("root_ca"), PfxFile: r.PostFormValue("pfx"),
		PfxSecret: r.PostFormValue("pfx_secret"), Hidden: r.PostFormValue("hidden") != "", Auto: r.PostFormValue("auto") != ""})
	show := func(fl *Flash) { s.showWifi(w, r, ses, group, "", &f, fl) }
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
	p, err := s.wifiOf(r, ses, c, n, g)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if f.Path != "" && !slices.ContainsFunc(p.Networks, func(x WifiNetwork) bool { return x.Path == f.Path && x.Editable }) {
		show(&Flash{Key: "state.changed", Status: http.StatusConflict}) // gone, or changed by hand, since
		return
	}
	if key := checkWifi(&f, p.Secrets, p.Certs, p.Pfxs, p.Networks); key != "" {
		show(&Flash{Key: key, Status: http.StatusBadRequest})
		return
	}
	text, err := wifiText(f)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	h := sha256.Sum256(text)
	s.editNext(w, r, ses, "/state/wifi?group="+url.QueryEscape(g), show, func(d *verify.StateDraft) error {
		path := f.Path
		if path == "" { // 50-wifi-<name>.ps1, -2 and on for a name taken: the scripts' own numbers left to them
			base := "groups/" + g + "/scripts/50-wifi-" + slug(f.Ssid)
			path = base + ".ps1"
			for i := 2; slices.ContainsFunc(slices.Collect(maps.Keys(d.Files)), func(p string) bool { return strings.EqualFold(p, path) }); i++ {
				path = fmt.Sprintf("%s-%d.ps1", base, i)
			}
		}
		return statements.SetFile(d, g, path, hex.EncodeToString(h[:]), f.Path == "")
	}, text)
}

// removeWifi takes a network's copy out of the group: the computers then remove its profile.
func (s *Server) removeWifi(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	group, path := r.PostFormValue("group"), r.PostFormValue("path")
	show := func(fl *Flash) { s.showWifi(w, r, ses, group, "", nil, fl) }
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
	p, err := s.wifiOf(r, ses, c, n, g)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	i := slices.IndexFunc(p.Networks, func(x WifiNetwork) bool { return x.Path == path })
	if i < 0 {
		show(&Flash{Key: "state.changed", Status: http.StatusConflict})
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.PostFormValue("confirm")), p.Networks[i].Name) { // as a script's removal
		show(&Flash{Key: "editor.confirmremovefile"})
		return
	}
	s.editNext(w, r, ses, "/state/wifi?group="+url.QueryEscape(g), show, func(d *verify.StateDraft) error {
		return statements.RemoveFile(d, g, path)
	})
}

// slug is a network's name as a file's: lower case ASCII letters and digits, a dash between their runs, at most 30.
func slug(name string) string {
	s := strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(s) > 30 {
		s = strings.TrimRight(s[:30], "-")
	}
	if s == "" {
		s = "network"
	}
	return s
}
