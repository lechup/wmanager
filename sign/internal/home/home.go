// Package home is what wmanager-sign keeps on the administrator's computer, in a folder only its user can open
// ($WMANAGER_SIGN_HOME, or wmanager-sign in the user's configuration folder):
//
//	server                         the server it was set up with last
//	release-installed              the newest release whose wmanager-sign `update` installed or found running here
//	release-certificate            the release certificate trusted (its SHA-256) since an installed release named it
//	servers/<host[_port]>/
//	    token.json                 the sign API's token and when it ends
//	    keys.json                  the signing keys made here: their ids, public keys and credential ids
//	companies/<id>.json            each company's fingerprint and the whole chain it verified (and its states, the
//	                               newest audit entry seen and those seen within the log's period), under the
//	                               company's own id (the hash of its first admin list)
//
// The chains are what protect the administrator against a server that shows an older chain or another one: they
// are written only after being checked, and only ever replaced by a longer chain that starts with them.
package home

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/verify"
)

// Home is the folder.
type Home struct {
	Dir string
	// checked are the chains checked already in this run, by the hash of their file: each is checked once.
	checked map[[32]byte]*verify.Chain
}

// Default is $WMANAGER_SIGN_HOME, or wmanager-sign in the user's configuration folder.
func Default() (*Home, error) {
	if d := os.Getenv("WMANAGER_SIGN_HOME"); d != "" {
		return &Home{Dir: d}, nil
	}
	c, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	return &Home{Dir: filepath.Join(c, "wmanager-sign")}, nil
}

// write writes a file whole or not at all, readable by its user only.
func write(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return write(path, b)
}

// readJSON reads a file into v; false when there is none.
func readJSON(path string, v any) (bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}

// Init makes the folder, for its user only.
func (h *Home) Init() error {
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(h.Dir, 0o700)
}

// DefaultServer is the server set up last, or "".
func (h *Home) DefaultServer() (string, error) {
	b, err := os.ReadFile(filepath.Join(h.Dir, "server"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(b)), err
}

// SetDefaultServer keeps the server set up last.
func (h *Home) SetDefaultServer(server string) error {
	return write(filepath.Join(h.Dir, "server"), []byte(server+"\n"))
}

// InstalledRelease is the newest release whose wmanager-sign `update` installed or found running here (its tag), ""
// for none.
func (h *Home) InstalledRelease() (string, error) {
	b, err := os.ReadFile(filepath.Join(h.Dir, "release-installed"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(b)), err
}

// SetInstalledRelease keeps the newest release installed, whole or not at all.
func (h *Home) SetInstalledRelease(tag string) error {
	return write(filepath.Join(h.Dir, "release-installed"), []byte(tag+"\n"))
}

// TrustedRelease is the release certificate trusted since an installed release named it next (its SHA-256, in
// lower-case hex), "" for none or for a file not as SetTrustedRelease writes it.
func (h *Home) TrustedRelease() (string, error) {
	b, err := os.ReadFile(filepath.Join(h.Dir, "release-certificate"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if s := strings.TrimSpace(string(b)); hex64.MatchString(s) {
		return s, nil
	}
	return "", nil
}

// SetTrustedRelease keeps the release certificate trusted from now on, whole or not at all.
func (h *Home) SetTrustedRelease(hash string) error {
	if !hex64.MatchString(hash) {
		return fmt.Errorf("not a SHA-256 in hex: %q", hash)
	}
	return write(filepath.Join(h.Dir, "release-certificate"), []byte(hash+"\n"))
}

// Server is what wmanager-sign keeps of one server.
type Server struct {
	URL string
	dir string
}

// Server is a server's folder; its address is https://host[:port] as api.Normalize writes it. The folder is the
// host, "_" and the port when there is one; an IPv6 address is "ipv6_" and the address with "-" for ":".
func (h *Home) Server(server string) (*Server, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
		return nil, fmt.Errorf("not a server's address: %q", server)
	}
	name := u.Hostname()
	if strings.Contains(name, ":") {
		name = "ipv6_" + strings.ReplaceAll(name, ":", "-")
	}
	if p := u.Port(); p != "" {
		name += "_" + p
	}
	if !folderRe.MatchString(name) || strings.Contains(name, "..") || strings.HasPrefix(name, ".") {
		return nil, fmt.Errorf("not a server's address: %q", server)
	}
	return &Server{URL: server, dir: filepath.Join(h.Dir, "servers", name)}, nil
}

var folderRe = regexp.MustCompile(`^(ipv6_[0-9a-f-]+|[a-z0-9.-]+)(_[0-9]{1,5})?$`)

// Token is the sign API's token.
type Token struct {
	Token   string    `json:"token"`
	Account string    `json:"account"`
	Expires time.Time `json:"expires"`
}

func (s *Server) tokenPath() string { return filepath.Join(s.dir, "token.json") }

// Token is the token kept, or nil (none, or ended).
func (s *Server) Token(now time.Time) (*Token, error) {
	var t Token
	ok, err := readJSON(s.tokenPath(), &t)
	if err != nil || !ok || !now.Before(t.Expires) {
		return nil, err
	}
	return &t, nil
}

// SetToken keeps a token.
func (s *Server) SetToken(t Token) error { return writeJSON(s.tokenPath(), t) }

// ForgetToken removes the token.
func (s *Server) ForgetToken() error {
	err := os.Remove(s.tokenPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Key is a signing key made here. Its credential id lets the security key be asked for that key only.
type Key struct {
	ID           string    `json:"id"`
	COSE         []byte    `json:"cose"`
	CredentialID []byte    `json:"credential_id"`
	Account      string    `json:"account"`
	Made         time.Time `json:"made"`
}

func (s *Server) keysPath() string { return filepath.Join(s.dir, "keys.json") }

// Keys is the signing keys made here for this server.
func (s *Server) Keys() ([]Key, error) {
	var ks []Key
	_, err := readJSON(s.keysPath(), &ks)
	return ks, err
}

// AddKey keeps a key made here.
func (s *Server) AddKey(k Key) error {
	ks, err := s.Keys()
	if err != nil {
		return err
	}
	return writeJSON(s.keysPath(), append(ks, k))
}

// Company is what wmanager-sign keeps of a company: its fingerprint and the whole chain it verified, the name it
// had when it was taken, and the id each server gives it. It is filed under the company's own id (the hash of its
// first admin list), not under a server's id for it: a server that lists the company again under a new id still
// meets the chain held, and can't have it taken again from an older one.
type Company struct {
	Name        string            `json:"name"`
	Fingerprint string            `json:"fingerprint"`
	Servers     map[string]string `json:"servers"` // a server's address: its id of the company
	Chain       []verify.Signed   `json:"chain"`
	// State is the newest state verified here as the server handed it out.
	State *verify.Signed `json:"state,omitzero"`
	// Mine is the newest state signed here, whether or not the server took it or still shows it: the next one is
	// shown against the newer of the two, and has a higher serial.
	Mine *verify.Signed `json:"mine,omitzero"`
	// Former is the newest state seen signed by an administrator removed since: the computers that took it before
	// the newer admin list have it, so the next state is shown against it too while it isn't older than the others.
	Former *verify.Signed `json:"former,omitzero"`
	// Audits is the newest entry of the company's audit log seen here, for each server: the whole history a
	// server shows later must lead to it (or, once cut, be judged by when it was seen).
	Audits map[string]AuditHead `json:"audits,omitzero"`
	// AuditSeen is the entries of the audit log seen here within its period, for each server, oldest first: the first
	// seen each day (v1.3, 26b). A cut of the log's start may not pass one seen less than the period ago.
	AuditSeen map[string][]AuditHead `json:"audit_seen,omitzero"`
	// AuditAnchors is the last entry cut off the start of the audit log, for each server, as taken here (v1.3, 26b):
	// a cut is judged when its anchor moves past it.
	AuditAnchors map[string]AuditHead `json:"audit_anchors,omitzero"`

	// Added is the files added here with add-file, by their hash: a file that isn't text is signed only when it
	// was added here, from the administrator's own disk.
	Added map[string]AddedFile `json:"added,omitzero"`

	// Marks is the newest lost or found mark of each computer seen here, checked, or signed here (v1.2, requirement
	// 30): a server that no longer shows it withholds it.
	Marks map[string]verify.Signed `json:"marks,omitzero"`

	accepted map[string]bool      // heads accepted anew in this run: they replace the one kept
	forgot   map[string]time.Time // the heads seen before these times are forgotten (SeeAudit), in the file too
}

// AddedFile is a file added here: its name on this computer, its size, and when it was signed in a state.
type AddedFile struct {
	From string    `json:"from"`
	Size int64     `json:"size"`
	At   time.Time `json:"at"`
}

// AuditHead is an entry of an audit log: its number and its hash (of the one before and its own bytes), and when it
// was seen here as the log's newest, by this computer's clock (zero: before v1.3, not known).
type AuditHead struct {
	Seq  int64     `json:"seq"`
	Hash [32]byte  `json:"hash"`
	At   time.Time `json:"at,omitzero"`
	// Replaced: of a history replaced since by audit accept (in AuditSeen): its time still bounds a cut (the entries
	// numbered after it were added after it was seen, in either history), its hash no longer counts
	Replaced bool `json:"replaced,omitzero"`
}

// SeeAudit keeps head, seen now as a server's newest entry, as the newest seen and among those seen within the
// period of keepDays (the first of each day; the ones seen more than the period and a day ago are forgotten, as no
// cut can be judged by them). A period of 0 (the log kept whole) keeps them MinKeep days, should a period come later.
//
// anchor is the log's anchor, nil when it wasn't cut.
func (c *Company) SeeAudit(server string, head AuditHead, anchor *AuditHead, keepDays int) {
	if c.Audits == nil {
		c.Audits = map[string]AuditHead{}
	}
	if c.AuditSeen == nil {
		c.AuditSeen = map[string][]AuditHead{}
	}
	if c.AuditAnchors == nil {
		c.AuditAnchors = map[string]AuditHead{}
	}
	if was, ok := c.AuditAnchors[server]; anchor != nil && (!ok || was.Seq < anchor.Seq) {
		c.AuditAnchors[server] = *anchor
	}
	c.Audits[server] = head
	seen := c.AuditSeen[server]
	if n := len(seen); n == 0 || !sameDay(seen[n-1].At, head.At) || seen[n-1].Seq > head.Seq {
		seen = append(seen, head)
	}
	c.AuditSeen[server] = forget(seen, head.At, keepDays)
	if c.forgot == nil {
		c.forgot = map[string]time.Time{}
	}
	c.forgot[server] = since(head.At, keepDays)
}

// MinKeep is the shortest period of an audit log, in days (verify.MinAuditKeep).
const MinKeep = 730

func sameDay(a, b time.Time) bool {
	ay, am, ad := a.UTC().Date()
	by, bm, bd := b.UTC().Date()
	return ay == by && am == bm && ad == bd
}

// forget drops the heads seen more than the period of keepDays and a day before now.
func forget(seen []AuditHead, now time.Time, keepDays int) []AuditHead {
	from := since(now, keepDays)
	return slices.DeleteFunc(seen, func(h AuditHead) bool { return h.At.Before(from) })
}

// since is the time before which a head seen no longer bounds a cut: the period of keepDays (MinKeep at least) and a
// day before now.
func since(now time.Time, keepDays int) time.Time {
	return now.Add(-time.Duration(max(keepDays, MinKeep)+1) * 24 * time.Hour)
}

// mergeSeen is the heads seen of two copies of a company, oldest first, the first of each day.
func mergeSeen(a, b []AuditHead) []AuditHead {
	all := slices.Concat(a, b)
	slices.SortStableFunc(all, func(x, y AuditHead) int {
		if c := x.At.Compare(y.At); c != 0 {
			return c
		}
		return cmpInt(x.Seq, y.Seq)
	})
	var out []AuditHead
	for _, h := range all {
		if n := len(out); n == 0 || !sameDay(out[n-1].At, h.At) {
			out = append(out, h)
		}
	}
	return out
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// AcceptAudit replaces the head kept for a server with another, and the anchor with the log's now (nil: not cut), as
// the administrator decides (e.g. after the server was moved or restored). The heads seen before stay, as of the
// history replaced: when they were seen still bounds a cut.
func (c *Company) AcceptAudit(server string, head AuditHead, anchor *AuditHead) {
	if c.Audits == nil {
		c.Audits = map[string]AuditHead{}
	}
	if c.accepted == nil {
		c.accepted = map[string]bool{}
	}
	if c.AuditSeen == nil {
		c.AuditSeen = map[string][]AuditHead{}
	}
	old := slices.Clone(c.AuditSeen[server])
	if was, ok := c.Audits[server]; ok {
		old = append(old, was)
	}
	for i := range old {
		old[i].Replaced = true
	}
	c.Audits[server], c.accepted[server] = head, true
	c.AuditSeen[server] = append(old, head)
	if c.AuditAnchors == nil {
		c.AuditAnchors = map[string]AuditHead{}
	}
	delete(c.AuditAnchors, server)
	if anchor != nil {
		c.AuditAnchors[server] = *anchor
	}
}

// Serial is a state's serial, or 0 for none.
func Serial(s *verify.Signed) int64 {
	if s == nil {
		return 0
	}
	st, err := verify.ParseState(s.Statement)
	if err != nil {
		return 0
	}
	return st.Serial
}

// Position is a state's position (its admin list, then its serial); the zero one for none.
func Position(s *verify.Signed) verify.Position {
	if s == nil {
		return verify.Position{}
	}
	st, err := verify.ParseState(s.Statement)
	if err != nil {
		return verify.Position{}
	}
	return st.Position()
}

// Newer is the newer of two states by their position, the one held when they stand at the same one.
func Newer(held, next *verify.Signed) *verify.Signed {
	if held != nil && !Position(held).Before(Position(next)) {
		return held
	}
	return next
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (h *Home) companyPath(id string) (string, error) {
	if !hex64.MatchString(id) {
		return "", fmt.Errorf("not a company's id: %q", id)
	}
	return filepath.Join(h.Dir, "companies", id+".json"), nil
}

// Company is a company held, by its own id, with its chain checked again against its fingerprint; nil when it
// isn't held.
func (h *Home) Company(id string) (*Company, *verify.Chain, error) {
	p, err := h.companyPath(id)
	if err != nil {
		return nil, nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var c Company
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", p, err)
	}
	sum := sha256.Sum256(b)
	ch := h.checked[sum]
	if ch == nil {
		if ch, err = verify.VerifyChain(c.Fingerprint, c.Chain); err != nil {
			return nil, nil, fmt.Errorf("the chain kept in %s doesn't check: %w", p, err)
		}
		if h.checked == nil {
			h.checked = map[[32]byte]*verify.Chain{}
		}
		h.checked[sum] = ch
	}
	if ch.CompanyID() != id {
		return nil, nil, fmt.Errorf("the chain kept in %s is another company's", p)
	}
	if c.Servers == nil {
		c.Servers = map[string]string{}
	}
	// A copy: callers extend it.
	return &c, &verify.Chain{Company: ch.Company, Lists: slices.Clone(ch.Lists), Signed: slices.Clone(ch.Signed)}, nil
}

// Companies is every company held.
func (h *Home) Companies() ([]*Company, []*verify.Chain, error) {
	names, err := filepath.Glob(filepath.Join(h.Dir, "companies", "*.json"))
	if err != nil {
		return nil, nil, err
	}
	var cs []*Company
	var chs []*verify.Chain
	for _, n := range names {
		c, ch, err := h.Company(strings.TrimSuffix(filepath.Base(n), ".json"))
		if err != nil {
			return nil, nil, err
		}
		if c != nil {
			cs, chs = append(cs, c), append(chs, ch)
		}
	}
	return cs, chs, nil
}

// ByServer is the company held that a server calls by its id; nil when none.
func (h *Home) ByServer(server, serverID string) (*Company, *verify.Chain, error) {
	cs, chs, err := h.Companies()
	if err != nil {
		return nil, nil, err
	}
	for i, c := range cs {
		if id, ok := c.Servers[server]; ok && id == serverID {
			return c, chs[i], nil
		}
	}
	return nil, nil, nil
}

// SetCompany keeps a company with its checked chain. A chain is only ever replaced by one that starts with it: the
// caller checks that with verify.Chain.Update; this checks it again. A company held keeps the name it was taken
// with, and the ids other servers give it.
func (h *Home) SetCompany(c *Company, ch *verify.Chain) error {
	p, err := h.companyPath(ch.CompanyID())
	if err != nil {
		return err
	}
	name, servers, state, mine, former, audits := c.Name, maps.Clone(c.Servers), c.State, c.Mine, c.Former, maps.Clone(c.Audits)
	seen, anchors := maps.Clone(c.AuditSeen), maps.Clone(c.AuditAnchors)
	if seen == nil {
		seen = map[string][]AuditHead{}
	}
	if anchors == nil {
		anchors = map[string]AuditHead{}
	}
	added := maps.Clone(c.Added)
	if added == nil {
		added = map[string]AddedFile{}
	}
	marks := maps.Clone(c.Marks)
	if marks == nil {
		marks = map[string]verify.Signed{}
	}
	if audits == nil {
		audits = map[string]AuditHead{}
	}
	if servers == nil {
		servers = map[string]string{}
	}
	if old, held, err := h.Company(ch.CompanyID()); err != nil {
		return err
	} else if held != nil {
		if err := held.Update(ch.Signed); err != nil {
			return err
		}
		name = old.Name
		for k, v := range old.Servers {
			if _, ok := servers[k]; !ok {
				servers[k] = v
			}
		}
		// A state held is only replaced by a newer one, unless the caller drops the one signed here.
		state, mine, former = Newer(old.State, state), Newer(old.Mine, mine), Newer(old.Former, former)
		for h, f := range old.Added {
			if _, ok := added[h]; !ok {
				added[h] = f
			}
		}
		// A computer's mark kept is only replaced by one signed later
		for id, m := range old.Marks {
			if n, ok := marks[id]; !ok || markTime(n).Before(markTime(m)) {
				marks[id] = m
			}
		}
		// An audit head seen only moves forward, unless the administrator accepted another; the heads seen within
		// the period are those of both copies.
		for srv, oh := range old.Audits {
			if nh, ok := audits[srv]; !c.accepted[srv] && (!ok || nh.Seq < oh.Seq) {
				audits[srv] = oh
			}
		}
		for srv, was := range old.AuditSeen {
			if !c.accepted[srv] {
				seen[srv] = mergeSeen(was, seen[srv])
			}
		}
		// What this run forgot, the other copy doesn't bring back
		for srv, from := range c.forgot {
			seen[srv] = slices.DeleteFunc(slices.Clone(seen[srv]), func(h AuditHead) bool { return h.At.Before(from) })
		}
		for srv, oa := range old.AuditAnchors {
			if na, ok := anchors[srv]; !c.accepted[srv] && (!ok || na.Seq < oa.Seq) {
				anchors[srv] = oa
			}
		}
	}
	return writeJSON(p, Company{Name: name, Fingerprint: verify.Fingerprint(ch.Company), Servers: servers, Chain: ch.Signed,
		State: state, Mine: mine, Former: former, Audits: audits, AuditSeen: seen, AuditAnchors: anchors, Added: added,
		Marks: marks})
}

// markTime is a kept mark's signing time (zero for one that doesn't read: it was checked when it was kept).
func markTime(s verify.Signed) time.Time {
	if m, err := verify.ParseMark(s.Statement); err == nil {
		return m.SignedAt
	}
	return time.Time{}
}

// ForgetCompany removes a company held: only for a first list the server refused, never for a chain taken.
func (h *Home) ForgetCompany(id string) error {
	p, err := h.companyPath(id)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

// RandomHex is n random bytes in hex.
func RandomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
