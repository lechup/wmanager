package web

import (
	"cmp"
	"encoding/hex"
	"maps"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lechup/wmanager/internal/scriptlines"
	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The secrets' names in the panel (stage 4a-4, docs/state.md): the state names each secret, with the salted hash
// of its value, which wmanager-sign asks for and the server never sees. A name is added here, or from a script that
// declares it (# wmanager-secrets) and the state hasn't; one a package source's password is stays while the
// source names it.

// SecretsPage is the secrets' names.
type SecretsPage struct {
	Company accounts.Company
	Next    statements.Next
	Secrets []SecretRow
	Missing []SecretRow // declared by scripts, not in the state
	Unread  []string    // scripts whose comment lines can't be read here, so their secrets aren't listed
	Flash   *Flash
}

// SecretRow is a secret's name, with what uses it.
type SecretRow struct {
	Name    string
	Scripts []string // the scripts that declare it
	Source  string   // the package source whose password it is, if one
	// Networks are the networks SNMP may take it in (v1.4), by name or subnet; removing it takes it from them
	Networks []string
}

func (s *Server) secretsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showSecrets(w, r, ses, nil)
}

func (s *Server) showSecrets(w http.ResponseWriter, r *http.Request, ses auth.Session, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	declared, unread, err := s.declaredSecrets(r, ses, c, n.Draft)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p := SecretsPage{Company: c, Next: n, Unread: unread, Flash: f}
	for _, name := range n.Draft.Secrets {
		row := SecretRow{Name: name}
		for _, src := range n.Draft.Settings.ChocolateySources {
			if src.PasswordSecret == name {
				row.Source = src.Name
			}
		}
		for _, nw := range n.Draft.Networks {
			if slices.Contains(nw.SNMP, name) {
				row.Networks = append(row.Networks, cmp.Or(nw.Name, nw.Subnet))
			}
		}
		for k, scripts := range declared {
			if strings.EqualFold(k, name) {
				row.Scripts = append(row.Scripts, scripts...)
				delete(declared, k)
			}
		}
		slices.Sort(row.Scripts)
		p.Secrets = append(p.Secrets, row)
	}
	for _, k := range slices.Sorted(maps.Keys(declared)) {
		scripts := declared[k]
		slices.Sort(scripts)
		p.Missing = append(p.Missing, SecretRow{Name: k, Scripts: scripts})
	}
	s.render(w, r, f.status(), "state_secrets", &ses, Page{Data: p})
}

// declaredSecrets are the secrets the draft's scripts declare (# wmanager-secrets), each with the scripts, by the
// name as first declared in the scripts' order (names regardless of case), the scripts read at once; and the
// scripts whose comment lines can't be read here (not UTF-8, as one in UTF-16 the computers read; added with
// add-file, not kept as text; a comment line in error), whose secrets aren't among them.
func (s *Server) declaredSecrets(r *http.Request, ses auth.Session, c accounts.Company, d verify.StateDraft) (map[string][]string, []string, error) {
	var paths []string
	var hashes [][32]byte
	for _, p := range slices.Sorted(maps.Keys(d.Files)) { // in order: the same spelling first each time
		if b, err := hex.DecodeString(d.Files[p]); library.KindOf(p) != "" && err == nil && len(b) == 32 {
			paths, hashes = append(paths, p), append(hashes, [32]byte(b))
		}
	}
	contents, err := statements.Files(r.Context(), s.Store, ses.AccountID, c.ID, hashes)
	if err != nil {
		return nil, nil, err
	}
	out := map[string][]string{}
	var unread []string
	for i, p := range paths {
		content, ok := contents[hashes[i]]
		if !ok || !utf8.Valid(content) {
			unread = append(unread, p)
			continue
		}
		names, err := scriptlines.Secrets(strings.ReplaceAll(strings.TrimPrefix(string(content), "\ufeff"), "\r\n", "\n"))
		if err != nil {
			unread = append(unread, p)
			continue
		}
		for _, n := range names {
			key := n
			for k := range out {
				if strings.EqualFold(k, n) {
					key = k
				}
			}
			if !slices.Contains(out[key], p) {
				out[key] = append(out[key], p)
			}
		}
	}
	return out, unread, nil
}

func (s *Server) addSecret(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showSecrets(w, r, ses, f) }
	name := strings.TrimSpace(r.PostFormValue("name"))
	if verify.CheckSecretName(name) != nil {
		show(&Flash{Key: "editor.badsecretname"})
		return
	}
	s.editNext(w, r, ses, "/state/secrets", show, func(d *verify.StateDraft) error { return statements.AddSecret(d, name) })
}

func (s *Server) removeSecret(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showSecrets(w, r, ses, f) }
	name := r.PostFormValue("name")
	s.editNext(w, r, ses, "/state/secrets", show, func(d *verify.StateDraft) error { return statements.RemoveSecret(d, name) })
}
