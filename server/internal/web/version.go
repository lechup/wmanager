package web

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/releases"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The version and the release in the panel (stage 4a-4, docs/state.md; the full editor decided 2026-11-29):
// wmanager's version of the company and the groups' own versions (today's version.psd1), and the release
// certificate the computers accept, which decides whose signed agent and payload they take. The server's own
// release (WMANAGER_AGENT_DIR) is one click away; another is given by its certificate or its SHA-256.
// Stage 6 fills in a version's files and checks both against the signed releases.

// VersionPage is the version and the release.
type VersionPage struct {
	Company  accounts.Company
	Next     statements.Next
	Groups   []GroupVersionRow
	Names    []string // the draft's groups, for the one given a version
	Server   ReleaseInfo
	Same     bool // the state names the server's release and version
	SameCert bool // ... its release certificate
	Known    bool // the company's version names its files
	Newer    string
	Flash    *Flash
}

// GroupVersionRow is a group's own version, and whether its files are named (the server's release, signed with the
// draft's release certificate).
type GroupVersionRow struct {
	Group, Name string
	Known       bool
}

// ReleaseInfo is the release of the agent the server has, if it has one.
type ReleaseInfo struct {
	Release, Version string
	Subject          string
	Until            time.Time
}

// serverRelease reads the agent folder's certificate and version, each once, so that what the page shows of the
// certificate is of the hash it names: the SHA-256 of its DER (inside a PEM, if one), as wmanager-sign hashes one;
// no release when the file isn't a certificate (CheckAgentDir says so in the server's log), an empty version when
// VERSION isn't a release's tag.
func (s *Server) serverRelease() ReleaseInfo {
	var info ReleaseInfo
	if s.AgentDir == "" {
		return info
	}
	if der, c, err := s.agentCertificate(); err == nil && c != nil {
		info.Release = verify.CertHash(der)
		info.Subject, info.Until = c.Subject.String(), c.NotAfter
	}
	if v, err := os.ReadFile(filepath.Join(s.AgentDir, "VERSION")); err == nil && len(v) < 100 {
		if name := strings.TrimSpace(string(v)); verify.CheckVersion(name) == nil {
			info.Version = name
		}
	}
	return info
}

// agentCertificate reads the agent folder's release-certificate.cer: its DER, given as DER or as one PEM block with
// nothing but white space after it, and the certificate it is; nil and no error when the folder has none. Bytes that
// aren't a certificate are an error, not a release: their hash would be one no certificate has, a state naming it one
// whose computers take no release.
func (s *Server) agentCertificate() ([]byte, *x509.Certificate, error) {
	raw, err := os.ReadFile(filepath.Join(s.AgentDir, "release-certificate.cer"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil, nil
	case err != nil:
		return nil, nil, err
	case len(raw) >= 64<<10:
		return nil, nil, errors.New("larger than 64 KiB")
	}
	if b, rest := pem.Decode(raw); b != nil {
		if b.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, nil, errors.New("not one PEM certificate")
		}
		raw = b.Bytes
	}
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, nil, err
	}
	return raw, c, nil
}

// CheckAgentDir says, for the server's log at its start, what is wrong with the agent folder's release certificate:
// nil when there is no folder, no file or a certificate.
func (s *Server) CheckAgentDir() error {
	if s.AgentDir == "" {
		return nil
	}
	_, _, err := s.agentCertificate()
	return err
}

func (s *Server) versionPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showVersion(w, r, ses, nil)
}

func (s *Server) showVersion(w http.ResponseWriter, r *http.Request, ses auth.Session, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	p := VersionPage{Company: c, Next: n, Server: s.serverRelease(), Flash: f}
	for _, g := range slices.SortedFunc(maps.Keys(n.Draft.Version.Groups), func(a, b string) int {
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	}) {
		v := n.Draft.Version.Groups[g]
		p.Groups = append(p.Groups, GroupVersionRow{g, v.Name, len(v.Files) > 0})
	}
	for _, g := range statements.Groups(n.Draft) {
		p.Names = append(p.Names, g.Name)
	}
	p.Known = len(n.Draft.Version.Files) > 0
	if i, ok, err := releases.Newest(r.Context(), s.Store, n.Draft.Release, n.Draft.Version.Name); err == nil && ok {
		p.Newer = i.Tag
	}
	p.SameCert = p.Server.Release != "" && p.Server.Release == n.Draft.Release
	p.Same = p.SameCert && p.Server.Version != "" && p.Server.Version == n.Draft.Version.Name
	s.render(w, r, f.status(), "state_version", &ses, Page{Data: p})
}

// certificateOf is a release certificate given in the form: a file (DER, or PEM as .cer files often are), or its
// SHA-256 typed (hex, its bytes apart by spaces or colons as tools show them). ok false: neither, or not one.
func certificateOf(r *http.Request) (hash string, ok bool) {
	if f, _, err := r.FormFile("certificate"); err == nil {
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
		if err != nil || len(raw) > 64<<10 {
			return "", false
		}
		if b, _ := pem.Decode(raw); b != nil && b.Type == "CERTIFICATE" {
			raw = b.Bytes
		}
		if _, err := x509.ParseCertificate(raw); err != nil {
			return "", false
		}
		h := sha256.Sum256(raw)
		return hex.EncodeToString(h[:]), true
	}
	typed := strings.NewReplacer(" ", "", ":", "", "\t", "").Replace(strings.TrimSpace(r.PostFormValue("fingerprint")))
	if b, err := hex.DecodeString(typed); err == nil && len(b) == 32 {
		return strings.ToLower(typed), true
	}
	return "", false
}

// setRelease sets the release: the server's own (its certificate and version), or a certificate given.
func (s *Server) setRelease(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showVersion(w, r, ses, f) }
	if r.PostFormValue("use") == "server" {
		srv := s.serverRelease()
		if srv.Release == "" || srv.Version == "" {
			show(&Flash{Key: "version.noserver"})
			return
		}
		if r.PostFormValue("release") != srv.Release || r.PostFormValue("version") != srv.Version {
			// the server's agent changed since the page showed it (selfhosted.sh agent): what was shown is set, or nothing
			show(&Flash{Key: "version.serverchanged", Status: http.StatusConflict})
			return
		}
		files, ok := s.readVersionFiles(w, r, ses, srv.Release, srv.Version)
		if !ok {
			return
		}
		s.editNext(w, r, ses, "/state/version", show, func(d *verify.StateDraft) error {
			if err := statements.SetRelease(d, srv.Release); err != nil {
				return err
			}
			if err := statements.SetVersion(d, srv.Version); err != nil {
				return err
			}
			return files.fill(d)
		})
		return
	}
	hash, ok := certificateOf(r)
	if !ok {
		show(&Flash{Key: "version.badcert"})
		return
	}
	files, ok := s.readVersionFiles(w, r, ses, hash, "") // another certificate's releases
	if !ok {
		return
	}
	s.editNext(w, r, ses, "/state/version", show, func(d *verify.StateDraft) error {
		if err := statements.SetRelease(d, hash); err != nil {
			return err
		}
		return files.fill(d)
	})
}

// versionFiles are the files of the releases the server keeps, by version and release certificate (nil: it keeps
// no such release), as a version's edit names them in the draft.
type versionFiles map[[2]string]map[string]string

// readVersionFiles reads the files of the versions an edit of the next state may name: each one the draft names now
// and the one given ("" none), of the release certificate given ("" the draft's). They are read before the edit,
// which holds its own transaction: a read of its own there would wait for a second connection while holding one, and
// a read that fails is the server's error, not "no files". ok false: answered.
func (s *Server) readVersionFiles(w http.ResponseWriter, r *http.Request, ses auth.Session, release, name string) (versionFiles, bool) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return nil, false
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return nil, false
	}
	if release == "" {
		release = n.Draft.Release
	}
	names := []string{n.Draft.Version.Name, name}
	for _, v := range n.Draft.Version.Groups {
		names = append(names, v.Name)
	}
	out := versionFiles{}
	for _, v := range names {
		key := [2]string{v, release}
		if _, done := out[key]; done || v == "" {
			continue
		}
		files, err := releases.FilesFor(r.Context(), s.Store, v, release)
		if err != nil && !errors.Is(err, releases.ErrNoRelease) {
			s.internal(w, r, err)
			return nil, false
		}
		out[key] = files
	}
	return out, true
}

// fill names the files of the draft's versions, from the releases the server keeps signed with its release
// certificate (none for a version it hasn't). A version not read before is of a draft changed since: ErrChanged.
func (f versionFiles) fill(d *verify.StateDraft) error {
	var err error
	statements.FillVersionFiles(d, func(name, release string) map[string]string {
		files, ok := f[[2]string{name, release}]
		if !ok && name != "" {
			err = statements.ErrChanged
		}
		return files
	})
	return err
}

func (s *Server) setVersion(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showVersion(w, r, ses, f) }
	name := strings.TrimSpace(r.PostFormValue("name"))
	if verify.CheckVersion(name) != nil {
		show(&Flash{Key: "version.badname"})
		return
	}
	files, ok := s.readVersionFiles(w, r, ses, "", name)
	if !ok {
		return
	}
	s.editNext(w, r, ses, "/state/version", show, func(d *verify.StateDraft) error {
		if err := statements.SetVersion(d, name); err != nil {
			return err
		}
		return files.fill(d)
	})
}

func (s *Server) setGroupVersion(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showVersion(w, r, ses, f) }
	group, name := strings.TrimSpace(r.PostFormValue("group")), strings.TrimSpace(r.PostFormValue("name"))
	switch {
	case verify.CheckGroupName(group) != nil:
		show(&Flash{Key: "editor.badgroupname"})
		return
	case verify.CheckVersion(name) != nil:
		show(&Flash{Key: "version.badname"})
		return
	}
	files, ok := s.readVersionFiles(w, r, ses, "", name)
	if !ok {
		return
	}
	s.editNext(w, r, ses, "/state/version", show, func(d *verify.StateDraft) error {
		if err := statements.SetGroupVersion(d, group, name); err != nil {
			return err
		}
		return files.fill(d)
	})
}

func (s *Server) removeGroupVersion(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showVersion(w, r, ses, f) }
	group := r.PostFormValue("group")
	s.editNext(w, r, ses, "/state/version", show, func(d *verify.StateDraft) error {
		return statements.RemoveGroupVersion(d, group)
	})
}
