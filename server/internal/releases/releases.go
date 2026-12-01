// Package releases keeps the releases of wmanager on the server (stage 6b, docs/server.md "Releases"): fetched from
// GitHub, each checked as the agent will check it (its SHA256SUMS signed with its release certificate, its files
// those SHA256SUMS names), so that computers don't need to reach GitHub, the panel fills a version's files in, and
// reminds of a new release. The server trusts none of it: a company's computers take a release only when its signed
// state names the release certificate and the files' hashes.
package releases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// GitHub is where wmanager's releases are listed.
const GitHub = "https://api.github.com/repos/lechup/wmanager/releases"

// Limits.
const (
	MaxFile  = 64 << 20 // a release's file the computers take
	PartSize = 1 << 20  // how much of a file one row holds
	Keep     = 10       // the newest releases fetched; older ones are left
	MaxSmall = 64 << 10 // SHA256SUMS, its signature, the certificate
)

// Tag is a release's tag.
var Tag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

// ErrNoRelease is a release, or a file of one, the server doesn't have.
var ErrNoRelease = errors.New("releases: no such release on the server")

// Files are the files of a release the computers take: the payload's ZIP and the agent.
func Files(tag string) []string { return []string{"wmanager-" + tag + ".zip", "wmanager-agent.exe"} }

// Small are the files of a release kept whole with it, which the agent checks the others with.
var Small = []string{"SHA256SUMS", "SHA256SUMS.sig", "release-certificate.cer"}

// Listed is a release as a source lists it: its assets by name, with where to get each.
type Listed struct {
	Tag         string
	Prerelease  bool
	PublishedAt time.Time
	Assets      map[string]string
}

// Source lists releases and gives their files.
type Source interface {
	List(ctx context.Context) ([]Listed, error)
	Get(ctx context.Context, url string, max int64) ([]byte, error)
}

// HTTPSource is a GitHub-like list of releases (GitHub's API, or one like it for tests).
type HTTPSource struct {
	URL    string
	Client *http.Client
}

func (h HTTPSource) client() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	return &http.Client{Timeout: 5 * time.Minute}
}

func (h HTTPSource) List(ctx context.Context) ([]Listed, error) {
	b, err := h.Get(ctx, h.URL+"?per_page=30", 4<<20)
	if err != nil {
		return nil, err
	}
	var rs []struct {
		Tag         string    `json:"tag_name"`
		Draft       bool      `json:"draft"`
		Prerelease  bool      `json:"prerelease"`
		PublishedAt time.Time `json:"published_at"`
		Assets      []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(b, &rs); err != nil {
		return nil, fmt.Errorf("releases: the list: %w", err)
	}
	var out []Listed
	for _, r := range rs {
		if r.Draft {
			continue
		}
		l := Listed{Tag: r.Tag, Prerelease: r.Prerelease, PublishedAt: r.PublishedAt, Assets: map[string]string{}}
		for _, a := range r.Assets {
			l.Assets[a.Name] = a.URL
		}
		out = append(out, l)
	}
	return out, nil
}

func (h HTTPSource) Get(ctx context.Context, url string, max int64) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("releases: %s isn't https", url)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "wmanager-server")
	resp, err := h.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("releases: %s answered %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("releases: %s is larger than %d bytes", url, max)
	}
	return b, nil
}

// DirSource is a folder of releases, a folder each, named by its tag and holding its files as its release page does
// (tools/sign-release.sh's folder): for a server that can't reach GitHub, given the releases by hand, and for the
// tests. Newest first, by their tags; a tag with a suffix (v1.2.0-rc1) is a pre-release.
type DirSource struct{ Dir string }

func (d DirSource) List(ctx context.Context) ([]Listed, error) {
	dirs, err := os.ReadDir(d.Dir)
	if err != nil {
		return nil, fmt.Errorf("releases: %w", err)
	}
	var out []Listed
	for _, e := range dirs {
		if !e.IsDir() || !Tag.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, fmt.Errorf("releases: %w", err)
		}
		files, err := os.ReadDir(filepath.Join(d.Dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("releases: %w", err)
		}
		l := Listed{Tag: e.Name(), Prerelease: strings.Contains(e.Name(), "-"), PublishedAt: info.ModTime().UTC(),
			Assets: map[string]string{}}
		for _, f := range files {
			if f.Type().IsRegular() {
				l.Assets[f.Name()] = "file://" + filepath.Join(d.Dir, e.Name(), f.Name())
			}
		}
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b Listed) int { return Compare(b.Tag, a.Tag) })
	return out, nil
}

// Get reads a file of a release in the folder (<tag>/<name>, a file of its own, not a link), no larger than max.
func (d DirSource) Get(ctx context.Context, url string, max int64) ([]byte, error) {
	path, ok := strings.CutPrefix(url, "file://")
	rel, err := filepath.Rel(d.Dir, path)
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if !ok || err != nil || filepath.Clean(path) != path || len(parts) != 2 || !Tag.MatchString(parts[0]) {
		return nil, fmt.Errorf("releases: %s isn't a release's file in %s", url, d.Dir)
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("releases: %s isn't a file of its own", url)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("releases: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("releases: %w", err)
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("releases: %s is larger than %d bytes", url, max)
	}
	return b, nil
}

// SourceOf is the source WMANAGER_RELEASES names: a folder (file:///path) or a GitHub-like list (https://).
func SourceOf(where string) Source {
	if dir, ok := strings.CutPrefix(where, "file://"); ok {
		return DirSource{Dir: dir}
	}
	return HTTPSource{URL: where}
}

// Fetch fetches the newest releases (Keep) the server doesn't have yet, each checked whole: its SHA256SUMS signed
// with its release certificate, the computers' files as SHA256SUMS names them. One that doesn't check is left (and
// said); the tags fetched are given.
func Fetch(ctx context.Context, s *store.Store, src Source, now time.Time, log *slog.Logger) ([]string, error) {
	listed, err := src.List(ctx)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT tag FROM releases`)
		if err != nil {
			return err
		}
		tags, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, t := range tags {
			have[t] = true
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	var fetched []string
	for i, l := range listed {
		if i >= Keep || !Tag.MatchString(l.Tag) || have[l.Tag] {
			continue
		}
		if err := fetchOne(ctx, s, src, l, now); err != nil {
			log.Warn("a release not taken", "tag", l.Tag, "err", err)
			continue
		}
		log.Info("a release taken", "tag", l.Tag)
		fetched = append(fetched, l.Tag)
	}
	return fetched, nil
}

func fetchOne(ctx context.Context, s *store.Store, src Source, l Listed, now time.Time) error {
	got := map[string][]byte{}
	for _, name := range append(append([]string{}, Small...), Files(l.Tag)...) {
		url, ok := l.Assets[name]
		if !ok {
			return fmt.Errorf("no %s (not a release signed for good)", name)
		}
		max := int64(MaxFile)
		if slices.Contains(Small, name) {
			max = MaxSmall
		}
		b, err := src.Get(ctx, url, max)
		if err != nil {
			return err
		}
		got[name] = b
		if name == Small[len(Small)-1] { // the small ones first: one that doesn't check isn't downloaded further
			if _, err := verify.VerifyRelease(got["SHA256SUMS"], got["SHA256SUMS.sig"], got["release-certificate.cer"]); err != nil {
				return err
			}
		}
	}
	return Put(ctx, s, l.Tag, l.Prerelease, l.PublishedAt, got, now)
}

// Put keeps a release from its files (Small and Files), checked as the agent checks one: SHA256SUMS signed with its
// release certificate, the computers' files as SHA256SUMS names them.
func Put(ctx context.Context, s *store.Store, tag string, prerelease bool, published time.Time, got map[string][]byte, now time.Time) error {
	if !Tag.MatchString(tag) {
		return fmt.Errorf("releases: %q isn't a release's tag", tag)
	}
	sums, err := verify.VerifyRelease(got["SHA256SUMS"], got["SHA256SUMS.sig"], got["release-certificate.cer"])
	if err != nil {
		return err
	}
	for _, name := range Files(tag) {
		h := sha256.Sum256(got[name])
		if want, ok := sums[name]; !ok || got[name] == nil || hex.EncodeToString(h[:]) != want || len(got[name]) > MaxFile {
			return fmt.Errorf("%s isn't as its SHA256SUMS names it", name)
		}
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO releases (tag, prerelease, published_at, sums, sig, cert, cert_hash, fetched_at)
		                           VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (tag) DO NOTHING`,
			tag, prerelease, published, got["SHA256SUMS"], got["SHA256SUMS.sig"], got["release-certificate.cer"],
			verify.CertHash(got["release-certificate.cer"]), now); err != nil {
			return err
		}
		for _, name := range Files(tag) {
			b := got[name]
			parts := (len(b) + PartSize - 1) / PartSize
			if _, err := tx.Exec(ctx, `INSERT INTO release_files (tag, name, sha256, size, parts) VALUES ($1, $2, $3, $4, $5)
			                           ON CONFLICT DO NOTHING`, tag, name, sums[name], len(b), parts); err != nil {
				return err
			}
			for n := range parts {
				part := b[n*PartSize : min(len(b), (n+1)*PartSize)]
				if _, err := tx.Exec(ctx, `INSERT INTO release_file_parts (tag, name, n, data) VALUES ($1, $2, $3, $4)
				                           ON CONFLICT DO NOTHING`, tag, name, n, part); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// Loop fetches the releases now, then every given while, until ctx ends.
func Loop(ctx context.Context, s *store.Store, src Source, every time.Duration, now func() time.Time, log *slog.Logger) {
	for {
		if _, err := Fetch(ctx, s, src, now(), log); err != nil && ctx.Err() == nil {
			log.Warn("the releases couldn't be listed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Info is a release the server has.
type Info struct {
	Tag         string
	Prerelease  bool
	PublishedAt time.Time
	CertHash    string
}

// List are the releases the server has, the newest first.
func List(ctx context.Context, s *store.Store) ([]Info, error) {
	var out []Info
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT tag, prerelease, published_at, cert_hash FROM releases`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Info, error) {
			var i Info
			err := r.Scan(&i.Tag, &i.Prerelease, &i.PublishedAt, &i.CertHash)
			return i, err
		})
		return err
	})
	sortNewest(out)
	return out, err
}

// FilesFor are the hashes of the files the computers take of a release the server has signed with the certificate
// given (its SHA-256): what a state's version names. ErrNoRelease when it has none such.
func FilesFor(ctx context.Context, s *store.Store, tag, certHash string) (map[string]string, error) {
	out := map[string]string{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT f.name, f.sha256 FROM release_files f JOIN releases r USING (tag)
		                            WHERE r.tag = $1 AND r.cert_hash = $2`, tag, certHash)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name, h string
			if err := rows.Scan(&name, &h); err != nil {
				return err
			}
			out[name] = h
		}
		return rows.Err()
	})
	if err == nil && len(out) == 0 {
		return nil, ErrNoRelease
	}
	return out, err
}

// Newest is the newest release (not a pre-release) signed with the certificate given, newer than the version given
// ("" for any): the one the panel reminds of.
func Newest(ctx context.Context, s *store.Store, certHash, than string) (Info, bool, error) {
	all, err := List(ctx, s)
	if err != nil {
		return Info{}, false, err
	}
	for _, i := range all {
		if !i.Prerelease && i.CertHash == certHash && (than == "" || Compare(i.Tag, than) > 0) {
			return i, true, nil
		}
	}
	return Info{}, false, nil
}

// WriteFile writes a file of a release the server has (one of Files, or of Small), a part at a time; first calls
// begin with its size. ErrNoRelease when it has none such.
func WriteFile(ctx context.Context, s *store.Store, tag, name string, begin func(size int64), w io.Writer) error {
	for i, small := range Small {
		if name != small {
			continue
		}
		var b []byte
		err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT `+[]string{"sums", "sig", "cert"}[i]+` FROM releases WHERE tag = $1`, tag).Scan(&b)
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoRelease
		}
		if err != nil {
			return err
		}
		begin(int64(len(b)))
		_, err = w.Write(b)
		return err
	}
	var size int64
	var parts int
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT size, parts FROM release_files WHERE tag = $1 AND name = $2`, tag, name).Scan(&size, &parts)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoRelease
	}
	if err != nil {
		return err
	}
	begin(size)
	for n := range parts { // each part in a transaction of its own: a slow download holds none open
		var data []byte
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT data FROM release_file_parts WHERE tag = $1 AND name = $2 AND n = $3`, tag, name, n).Scan(&data)
		}); err != nil {
			return err
		}
		if _, err := io.Copy(w, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}

// Compare compares two release tags as versions (vX.Y.Z, a pre-release before its release): -1, 0 or 1.
func Compare(a, b string) int {
	na, pa := split(a)
	nb, pb := split(b)
	for i := range 3 {
		if na[i] != nb[i] {
			if na[i] < nb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case pa == pb:
		return 0
	case pa == "":
		return 1
	case pb == "":
		return -1
	case pa < pb:
		return -1
	default:
		return 1
	}
}

func split(tag string) ([3]int, string) {
	var n [3]int
	core, pre, _ := strings.Cut(strings.TrimPrefix(tag, "v"), "-")
	for i, p := range strings.SplitN(core, ".", 3) {
		n[i], _ = strconv.Atoi(p)
	}
	return n, pre
}

func sortNewest(is []Info) {
	for i := 1; i < len(is); i++ {
		for j := i; j > 0 && Compare(is[j].Tag, is[j-1].Tag) > 0; j-- {
			is[j], is[j-1] = is[j-1], is[j]
		}
	}
}
