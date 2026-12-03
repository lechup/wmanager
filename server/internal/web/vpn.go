package web

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/pkglist"
	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// A group's VPN connections (v1.1, requirement 40; docs/v1.1.md, decided 2026-12-02: the panel's editor): a form per
// library item (vpn-windows, vpn-wireguard, vpn-openvpn) that writes the group's copy of it, one per connection, its
// settings from the fields and its secrets line naming the secrets it uses, as the Wi-Fi page does; for WireGuard
// each computer's address next to its public key (from its inventory); the package an item needs added to the
// group's list. The computers check it all again.

// vpnField is a setting of an item as the form has it.
type vpnField struct {
	Setting string
	Kind    string   // text, choice, secret, file, bool, number, addresses
	Choices []string // a choice's
	Ext     string   // a file's: the group's files of this extension
	Need    bool     // a text, a choice, a file: not empty
	Form    *regexp.Regexp
}

// vpnItem is an item the page writes: its fields, what it needs, and its own checks across them.
type vpnItem struct {
	Name    string
	Package string // the package it needs in the group's list ("" none)
	Fields  []vpnField
	check   func(v map[string]string) (setting, key string)
}

var (
	vpnName      = regexp.MustCompile(`^[^\\/:*?"<>|\x00-\x1f]{1,64}$`)
	hostName     = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	tunnelName   = regexp.MustCompile(`^[A-Za-z0-9_=+.-]{1,32}$`)
	ovpnName     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
	wgKey        = regexp.MustCompile(agentproto.WireGuardKeyForm)
	listSplit    = regexp.MustCompile(`[,;\s]+`)
	vpnAuthOf    = map[string][]string{"IKEv2": {"EAP", "MachineCertificate"}, "SSTP": {"EAP", "MSChapv2"}, "L2TP": {"EAP", "MSChapv2"}}
	vpnEndpoints = regexp.MustCompile(`^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]{1,253}):([0-9]{1,5})$`)
)

// prefixLength is a network's length as the computers take it (0 or a number without a leading zero: 00 isn't 0).
var prefixLength = regexp.MustCompile(`/(0|[1-9][0-9]{0,2})$`)

// networks says whether a list is of networks (address/length, an IPv4 one written in full), at least one.
func networks(list string) bool {
	items := slices.DeleteFunc(listSplit.Split(strings.TrimSpace(list), -1), func(s string) bool { return s == "" })
	for _, n := range items {
		ip, _, err := net.ParseCIDR(n)
		if err != nil || !prefixLength.MatchString(n) || ip.To4() != nil && strings.Count(strings.Split(n, "/")[0], ".") != 3 {
			return false
		}
	}
	return len(items) > 0
}

// everything says whether a list of networks has one of length 0 (WireGuard's kill switch).
func everything(list string) bool {
	for _, n := range listSplit.Split(strings.TrimSpace(list), -1) {
		if _, nw, err := net.ParseCIDR(n); err == nil {
			if ones, _ := nw.Mask.Size(); ones == 0 {
				return true
			}
		}
	}
	return false
}

// computerName is a computer's name as an address's row may give it (none of = ; , or spaces: the list's own).
var computerName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,63}$`)

var vpnItems = []vpnItem{
	{Name: "vpn-windows", Fields: []vpnField{
		{Setting: "Name", Kind: "text", Need: true, Form: vpnName},
		{Setting: "Server", Kind: "text", Need: true},
		{Setting: "Protocol", Kind: "choice", Choices: []string{"IKEv2", "SSTP", "L2TP"}, Need: true},
		{Setting: "Authentication", Kind: "choice", Choices: []string{"EAP", "MachineCertificate", "MSChapv2"}, Need: true},
		{Setting: "PskSecret", Kind: "secret"},
		{Setting: "SplitTunneling", Kind: "bool"},
		{Setting: "Routes", Kind: "text"},
		{Setting: "DnsSuffix", Kind: "text", Form: regexp.MustCompile(`^[A-Za-z0-9.-]{0,253}$`)},
		{Setting: "RememberCredential", Kind: "bool"},
	}, check: func(v map[string]string) (string, string) {
		if strings.TrimSpace(v["Name"]) != v["Name"] || strings.HasPrefix(v["Name"], ".") || len(utf16.Encode([]rune(v["Name"]))) > 64 {
			return "Name", "vpn.invalid" // Windows counts UTF-16 units
		}
		if !hostName.MatchString(v["Server"]) && net.ParseIP(v["Server"]) == nil {
			return "Server", "vpn.invalid"
		}
		if !slices.Contains(vpnAuthOf[v["Protocol"]], v["Authentication"]) {
			return "Authentication", "vpn.invalid"
		}
		if v["Protocol"] != "L2TP" {
			v["PskSecret"] = ""
		} else if v["PskSecret"] == "" {
			return "PskSecret", "vpn.needed"
		}
		if v["Routes"] != "" && !networks(v["Routes"]) {
			return "Routes", "vpn.invalid"
		}
		return "", ""
	}},
	{Name: "vpn-wireguard", Package: "wireguard", Fields: []vpnField{
		{Setting: "Name", Kind: "text", Need: true, Form: tunnelName},
		{Setting: "Addresses", Kind: "addresses"},
		{Setting: "Dns", Kind: "text"},
		{Setting: "PeerPublicKey", Kind: "text", Need: true, Form: wgKey},
		{Setting: "Endpoint", Kind: "text", Need: true},
		{Setting: "AllowedIPs", Kind: "text", Need: true},
		{Setting: "PresharedKeySecret", Kind: "secret"},
		{Setting: "Keepalive", Kind: "number"},
	}, check: func(v map[string]string) (string, string) {
		if m := vpnEndpoints.FindStringSubmatch(v["Endpoint"]); m == nil {
			return "Endpoint", "vpn.invalid"
		} else if p, _ := strconv.Atoi(m[2]); p < 1 || p > 65535 {
			return "Endpoint", "vpn.invalid"
		}
		if !networks(v["AllowedIPs"]) || everything(v["AllowedIPs"]) {
			return "AllowedIPs", "vpn.invalid"
		}
		for _, d := range listSplit.Split(strings.TrimSpace(v["Dns"]), -1) {
			if d != "" && net.ParseIP(d) == nil && !hostName.MatchString(d) {
				return "Dns", "vpn.invalid"
			}
		}
		if n, err := strconv.Atoi(v["Keepalive"]); err != nil || n < 0 || n > 65535 {
			return "Keepalive", "vpn.invalid"
		}
		for _, e := range strings.Split(v["Addresses"], ";") {
			if name, addr, ok := strings.Cut(e, "="); ok && (!computerName.MatchString(strings.TrimSpace(name)) || !networks(addr)) {
				return "Addresses", "vpn.invalid"
			}
		}
		return "", ""
	}},
	{Name: "vpn-openvpn", Package: "openvpn", Fields: []vpnField{
		{Setting: "Name", Kind: "text", Need: true, Form: ovpnName},
		{Setting: "ConfigFile", Kind: "file", Ext: ".ovpn", Need: true},
		{Setting: "Mode", Kind: "choice", Choices: []string{"auto", "user"}, Need: true},
		{Setting: "LoginUserSecret", Kind: "secret"},
		{Setting: "LoginPasswordSecret", Kind: "secret"},
	}, check: func(v map[string]string) (string, string) {
		if v["Mode"] == "user" {
			v["LoginUserSecret"], v["LoginPasswordSecret"] = "", ""
		}
		if (v["LoginUserSecret"] == "") != (v["LoginPasswordSecret"] == "") {
			return "LoginPasswordSecret", "vpn.needed"
		}
		return "", ""
	}},
}

func vpnItemOf(name string) (vpnItem, bool) {
	i := slices.IndexFunc(vpnItems, func(it vpnItem) bool { return it.Name == name })
	if i < 0 {
		return vpnItem{}, false
	}
	return vpnItems[i], true
}

// VpnConnection is a copy of one of the items in the group.
type VpnConnection struct {
	Item, Path, Name string // Name: its file's (typed to remove it)
	Revision         int
	Values           map[string]string // its settings, when Editable
	Editable, Older  bool
}

// VpnForm is the form shown: an item's fields with their values and choices.
type VpnForm struct {
	Item, Path string
	Fields     []VpnFieldView
	Computers  []VpnComputer // WireGuard: the group's computers, their keys and addresses
}

// VpnFieldView is a field as the page shows it.
type VpnFieldView struct {
	vpnField
	Value   string
	Options []string // a secret's or a file's choices
}

// VpnComputer is a computer of the group in WireGuard's form: its public key of the tunnel, its address.
type VpnComputer struct{ Name, Key, Address string }

// VpnPage is a group's VPN connections, the form (none: the list only) and the items it may add.
type VpnPage struct {
	Company     accounts.Company
	Next        statements.Next
	Group       string
	Connections []VpnConnection
	Form        *VpnForm
	Items       []string
	Flash       *Flash
}

// vpnValues are a copy's settings as the form's values (strings, "true"/"false", numbers), and whether the form
// writes it as it is.
func vpnValues(it vpnItem, text []byte) (map[string]string, bool) {
	got, err := library.Settings(text)
	if err != nil {
		return nil, false
	}
	v := map[string]string{}
	for _, s := range got {
		switch {
		case s.Value == "$true" || s.Value == "$false":
			v[s.Name] = strconv.FormatBool(s.Value == "$true")
		case strings.HasPrefix(s.Value, "'"):
			u, ok := library.Unquote(s.Value)
			if !ok {
				return nil, false
			}
			v[s.Name] = u
		default:
			v[s.Name] = s.Value
		}
	}
	lib, _ := library.Find(it.Name)
	_, rev, _, _ := library.Header(text)
	want, err := vpnText(it, v)
	return v, err == nil && rev == lib.Revision && string(want) == string(text)
}

// vpnText is the copy the form writes: the item with the values and the secrets they name.
func vpnText(it vpnItem, v map[string]string) ([]byte, error) {
	lib, _ := library.Find(it.Name)
	values := map[string]string{}
	var secrets []string
	for _, f := range it.Fields {
		switch f.Kind {
		case "bool":
			values[f.Setting] = library.Bool(v[f.Setting] == "true")
		case "number":
			n, err := strconv.Atoi(v[f.Setting])
			if err != nil {
				return nil, err
			}
			values[f.Setting] = strconv.Itoa(n)
		default:
			values[f.Setting] = library.Quote(v[f.Setting])
			if f.Kind == "secret" && v[f.Setting] != "" && !slices.Contains(secrets, v[f.Setting]) {
				secrets = append(secrets, v[f.Setting])
			}
		}
	}
	return library.WithSettings(lib.Text, values, secrets)
}

// checkVpn is what is wrong with the values, as the page says it (the setting, the message's key; "" nothing): each
// field's kind and form, the secrets and files of the state, the item's own checks; names written as the state
// spells them.
func checkVpn(it vpnItem, v map[string]string, secrets, files []string) (string, string) {
	for _, f := range it.Fields {
		x := v[f.Setting]
		if strings.ContainsFunc(x, unicode.IsControl) {
			return f.Setting, "vpn.invalid"
		}
		switch f.Kind {
		case "text", "choice", "file":
			if x == "" && f.Need {
				return f.Setting, "vpn.needed"
			}
		}
		switch {
		case f.Kind == "choice" && x != "" && !slices.Contains(f.Choices, x):
			return f.Setting, "vpn.invalid"
		case f.Kind == "text" && x != "" && f.Form != nil && !f.Form.MatchString(x):
			return f.Setting, "vpn.invalid"
		case f.Kind == "secret" && x != "":
			if v[f.Setting] = spelling(secrets, x); v[f.Setting] == "" {
				return f.Setting, "vpn.nosecret"
			}
		case f.Kind == "file":
			var of []string
			for _, name := range files {
				if strings.HasSuffix(strings.ToLower(name), f.Ext) {
					of = append(of, name)
				}
			}
			if v[f.Setting] = spelling(of, x); v[f.Setting] == "" {
				return f.Setting, "vpn.nofile"
			}
		case f.Kind == "bool" && x != "true" && x != "false":
			return f.Setting, "vpn.invalid"
		}
	}
	return it.check(v)
}

// vpnOf is the page's data for a group: its connections (copies of the items), the state's secrets, the group's own
// files (in its folder), its computers (their names, for WireGuard).
func (s *Server) vpnOf(r *http.Request, ses auth.Session, c accounts.Company, n statements.Next, group string) (VpnPage, []string, error) {
	p := VpnPage{Company: c, Next: n, Group: group}
	for _, it := range vpnItems {
		p.Items = append(p.Items, it.Name)
	}
	var scripts []statements.ScriptFile
	var hashes [][32]byte
	var files []string
	for _, f := range statements.GroupFiles(n.Draft, group) {
		switch {
		case f.Folder == "" && strings.Count(f.Path, "/") == 2:
			files = append(files, f.Name)
		case strings.EqualFold(f.Folder, "scripts"):
			if h, err := hex.DecodeString(n.Draft.Files[f.Path]); err == nil && len(h) == 32 {
				scripts, hashes = append(scripts, f), append(hashes, [32]byte(h))
			}
		}
	}
	contents, err := statements.Files(r.Context(), s.Store, ses.AccountID, c.ID, hashes)
	if err != nil {
		return p, nil, err
	}
	for i, f := range scripts {
		name, rev, _, ok := library.Header(contents[hashes[i]])
		it, known := vpnItemOf(strings.ToLower(name))
		if !ok || !known {
			continue
		}
		lib, _ := library.Find(it.Name)
		values, editable := vpnValues(it, contents[hashes[i]])
		p.Connections = append(p.Connections, VpnConnection{Item: it.Name, Path: f.Path, Name: f.Name, Revision: rev,
			Values: values, Editable: editable, Older: rev != lib.Revision})
	}
	return p, files, nil
}

// groupComputers are the group's computers: the state's whose groups have it, and those enrolled it doesn't list yet
// that take it from the groups for new computers; their ids and names.
func (s *Server) groupComputers(r *http.Request, ses auth.Session, c accounts.Company, n statements.Next, group string) ([][2]string, error) {
	enrolled, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		return nil, err
	}
	st := verify.State{Computers: n.Draft.Computers, Default: n.Draft.Default, DefaultNew: n.Draft.DefaultNew}
	var out [][2]string
	add := func(id, name string) {
		if slices.ContainsFunc(st.ViewOf(id).Groups, func(g string) bool { return strings.EqualFold(g, group) }) {
			out = append(out, [2]string{id, name})
		}
	}
	for _, dc := range n.Draft.Computers {
		add(dc.ID, dc.Name)
	}
	for _, e := range enrolled {
		if !slices.ContainsFunc(n.Draft.Computers, func(dc verify.Computer) bool { return dc.ID == e.ID }) {
			add(e.ID, e.Name)
		}
	}
	return out, nil
}

// vpnForm is the form of an item with values (nil: the item's own), its choices, and WireGuard's computers.
func (s *Server) vpnForm(r *http.Request, ses auth.Session, c accounts.Company, n statements.Next, group string, it vpnItem,
	path string, values map[string]string, files []string) (*VpnForm, error) {
	if values == nil {
		lib, _ := library.Find(it.Name)
		values, _ = vpnValues(it, lib.Text)
	}
	f := &VpnForm{Item: it.Name, Path: path}
	for _, fd := range it.Fields {
		view := VpnFieldView{vpnField: fd, Value: values[fd.Setting]}
		switch fd.Kind {
		case "secret":
			view.Options = n.Draft.Secrets
		case "file":
			for _, name := range files {
				if strings.HasSuffix(strings.ToLower(name), fd.Ext) {
					view.Options = append(view.Options, name)
				}
			}
		}
		f.Fields = append(f.Fields, view)
	}
	if it.Name == "vpn-wireguard" {
		keys, err := inventory.WireGuardKeys(r.Context(), s.Store, ses.AccountID, c.ID)
		if err != nil {
			return nil, err
		}
		have := map[string]string{} // the list's, by name in lower case
		var order []string
		for _, e := range strings.Split(values["Addresses"], ";") {
			if name, addr, ok := strings.Cut(e, "="); ok && strings.TrimSpace(name) != "" {
				have[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(addr)
				order = append(order, strings.TrimSpace(name))
			}
		}
		members, err := s.groupComputers(r, ses, c, n, group)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, m := range members {
			seen[strings.ToLower(m[1])] = true
			key := ""
			for tunnel, k := range keys[m[0]] { // the tunnel's file name, as Windows: regardless of case
				if strings.EqualFold(tunnel, values["Name"]) {
					key = k
				}
			}
			f.Computers = append(f.Computers, VpnComputer{Name: m[1], Key: key, Address: have[strings.ToLower(m[1])]})
		}
		for _, name := range order { // in the list, not (or no more) of the group: kept
			if !seen[strings.ToLower(name)] {
				f.Computers = append(f.Computers, VpnComputer{Name: name, Address: have[strings.ToLower(name)]})
			}
		}
	}
	return f, nil
}

func (s *Server) vpnPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	q := r.URL.Query()
	s.showVpn(w, r, ses, q.Get("group"), q.Get("item"), q.Get("path"), nil, nil)
}

// showVpn shows the page: the connection of path in its form, a new one of an item, or the form as typed.
func (s *Server) showVpn(w http.ResponseWriter, r *http.Request, ses auth.Session, group, item, path string, typed map[string]string, f *Flash) {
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
	p, files, err := s.vpnOf(r, ses, c, n, g)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Flash = f
	values := typed
	if path != "" && typed == nil {
		i := slices.IndexFunc(p.Connections, func(x VpnConnection) bool { return x.Path == path && x.Editable })
		if i < 0 {
			s.fail(w, r, http.StatusNotFound, "error.notfound")
			return
		}
		item, values = p.Connections[i].Item, p.Connections[i].Values
	}
	if it, ok := vpnItemOf(item); ok {
		if p.Form, err = s.vpnForm(r, ses, c, n, g, it, path, values, files); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	s.render(w, r, f.status(), "state_vpn", &ses, Page{Data: p})
}

// saveVpn writes a connection's copy (a new one at scripts/50-<item>-<name>.ps1, or the one edited in place) and,
// when its item needs a package the group's list hasn't, that package's line at the list's end.
func (s *Server) saveVpn(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	group, path := r.PostFormValue("group"), r.PostFormValue("path")
	it, ok := vpnItemOf(r.PostFormValue("item"))
	if !ok {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	v := map[string]string{}
	var rows [][2]string // WireGuard's addresses: each computer's name and address (empty ones left out)
	for _, f := range it.Fields {
		switch f.Kind {
		case "bool":
			v[f.Setting] = strconv.FormatBool(r.PostFormValue(f.Setting) != "")
		case "addresses":
			names, values := r.PostForm["addr_name"], r.PostForm["addr_value"]
			for i := range names {
				if i < len(values) && strings.TrimSpace(values[i]) != "" {
					rows = append(rows, [2]string{strings.TrimSpace(names[i]), strings.TrimSpace(values[i])})
				}
			}
		default:
			v[f.Setting] = strings.TrimSpace(r.PostFormValue(f.Setting))
		}
	}
	show := func(fl *Flash) { s.showVpn(w, r, ses, group, it.Name, path, v, fl) }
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
	p, files, err := s.vpnOf(r, ses, c, n, g)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	i := slices.IndexFunc(p.Connections, func(x VpnConnection) bool { return x.Path == path && x.Editable && x.Item == it.Name })
	if path != "" && i < 0 {
		show(&Flash{Key: "state.changed", Status: http.StatusConflict})
		return
	}
	if len(rows) > 0 { // a row's name is one of the group's computers' or one the list has already: nothing else
		members, err := s.groupComputers(r, ses, c, n, g)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		known := map[string]bool{}
		for _, m := range members {
			known[strings.ToLower(m[1])] = true
		}
		if i >= 0 {
			for _, e := range strings.Split(p.Connections[i].Values["Addresses"], ";") {
				if name, _, ok := strings.Cut(e, "="); ok {
					known[strings.ToLower(strings.TrimSpace(name))] = true
				}
			}
		}
		var addrs []string
		for _, row := range rows {
			if !known[strings.ToLower(row[0])] || !computerName.MatchString(row[0]) {
				show(&Flash{Key: "vpn.invalid", Text: "Addresses", Status: http.StatusBadRequest})
				return
			}
			addrs = append(addrs, row[0]+"="+row[1])
		}
		v["Addresses"] = strings.Join(addrs, "; ")
	}
	if setting, key := checkVpn(it, v, n.Draft.Secrets, files); key != "" {
		show(&Flash{Key: key, Text: setting, Status: http.StatusBadRequest})
		return
	}
	if it.Name == "vpn-openvpn" { // its .ovpn, when kept as text, as the computer checks it
		for path, hash := range n.Draft.Files {
			if !strings.EqualFold(path, "groups/"+g+"/"+v["ConfigFile"]) {
				continue
			}
			hb, _ := hex.DecodeString(hash)
			content, err := statements.File(r.Context(), s.Store, ses.AccountID, c.ID, [32]byte(hb))
			if err == nil {
				if key, text := checkOvpn(string(content), v["Mode"], v["LoginUserSecret"] != ""); key != "" {
					show(&Flash{Key: key, Text: text, Status: http.StatusBadRequest})
					return
				}
			} else if !errors.Is(err, statements.ErrNoFile) {
				s.internal(w, r, err)
				return
			}
		}
	}
	for _, x := range p.Connections {
		if x.Path != path && x.Item == it.Name && strings.EqualFold(x.Values["Name"], v["Name"]) {
			show(&Flash{Key: "vpn.taken", Status: http.StatusBadRequest})
			return
		}
	}
	text, err := vpnText(it, v)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	h := sha256.Sum256(text)
	uploads := [][]byte{text}
	// The package it needs, when neither the group's list nor the common one names it
	var list []byte
	if it.Package != "" {
		names := func(group string) (bool, string, error) {
			lp, has := statements.ListOf(n.Draft, group)
			if !has {
				return false, "", nil
			}
			hl, _ := hex.DecodeString(n.Draft.Files[lp])
			content, err := statements.File(r.Context(), s.Store, ses.AccountID, c.ID, [32]byte(hl))
			if err != nil {
				return false, "", err
			}
			got, err := pkglist.Parse(string(content))
			if err != nil {
				return false, "", err
			}
			return slices.ContainsFunc(got, func(pk pkglist.Package) bool { return strings.EqualFold(pk.Name, it.Package) }), string(content), nil
		}
		inCommon, _, errCommon := names("")
		inGroup, listText, errGroup := names(g)
		var le *pkglist.Error
		for _, e := range []error{errCommon, errGroup} {
			switch {
			case e == nil:
			case errors.Is(e, statements.ErrNoFile) || errors.As(e, &le): // not read here: not guessed at
				if !inCommon && !inGroup {
					show(&Flash{Key: "vpn.listunread", Text: it.Package, Status: http.StatusConflict})
					return
				}
			default:
				s.internal(w, r, e)
				return
			}
		}
		if !inCommon && !inGroup {
			if listText != "" && !strings.HasSuffix(listText, "\n") {
				listText += "\n"
			}
			list = []byte(listText + it.Package + "\n")
			uploads = append(uploads, list)
		}
	}
	s.editNext(w, r, ses, "/state/vpn?group="+url.QueryEscape(g), show, func(d *verify.StateDraft) error {
		at := path
		if at == "" { // 50-<item>-<name>.ps1, -2 and on for a name taken
			base := "groups/" + g + "/scripts/50-" + it.Name + "-" + slug(v["Name"])
			at = base + ".ps1"
			for i := 2; slices.ContainsFunc(slices.Collect(maps.Keys(d.Files)), func(p string) bool { return strings.EqualFold(p, at) }); i++ {
				at = fmt.Sprintf("%s-%d.ps1", base, i)
			}
		}
		if err := statements.SetFile(d, g, at, hex.EncodeToString(h[:]), path == ""); err != nil {
			return err
		}
		if list != nil {
			hl := sha256.Sum256(list)
			return statements.SetList(d, g, hex.EncodeToString(hl[:]))
		}
		return nil
	}, uploads...)
}

// checkOvpn is what the computer would refuse in an .ovpn (lib\OpenVpn.ps1 Test-WmOpenVpnSettings): no client
// configuration, a file beside it named, a login asked in Mode auto without one.
func checkOvpn(text, mode string, login bool) (string, string) {
	line := func(pattern string) bool { return regexp.MustCompile(`(?m)^\s*` + pattern).MatchString(text) }
	if !line(`client\s*$`) && !line(`remote\s+\S`) {
		return "vpn.ovpn.client", "-"
	}
	for _, o := range []string{"ca", "cert", "key", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret", "crl-verify", "extra-certs", "capath"} {
		if m := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(o) + `\s+(\S+)`).FindStringSubmatch(text); m != nil && m[1] != "[inline]" {
			return "vpn.ovpn.files", o
		}
	}
	if mode == "auto" && !login && line(`auth-user-pass\s*$`) && !strings.Contains(text, "<auth-user-pass>") {
		return "vpn.ovpn.login", "-"
	}
	return "", ""
}

// removeVpn takes a connection's copy out of the group, its file's name typed: the computers then remove it.
func (s *Server) removeVpn(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	group, path := r.PostFormValue("group"), r.PostFormValue("path")
	show := func(fl *Flash) { s.showVpn(w, r, ses, group, "", "", nil, fl) }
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
	p, _, err := s.vpnOf(r, ses, c, n, g)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	i := slices.IndexFunc(p.Connections, func(x VpnConnection) bool { return x.Path == path })
	if i < 0 {
		show(&Flash{Key: "state.changed", Status: http.StatusConflict})
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.PostFormValue("confirm")), p.Connections[i].Name) {
		show(&Flash{Key: "editor.confirmremovefile"})
		return
	}
	s.editNext(w, r, ses, "/state/vpn?group="+url.QueryEscape(g), show, func(d *verify.StateDraft) error {
		return statements.RemoveFile(d, g, path)
	})
}
