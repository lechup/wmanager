package app

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/verify"
)

// Releases is where wmanager-sign fetches a release's signed SHA256SUMS: GitHub's, never the server's (stage 6d,
// docs/sign.md "Versions").
const Releases = "https://github.com/lechup/wmanager/releases/download"

func (a *App) releasesURL() string {
	if a.Releases != "" {
		return a.Releases
	}
	return Releases
}

func (a *App) releasesHTTP() *http.Client {
	if a.ReleasesHTTP != nil {
		return a.ReleasesHTTP
	}
	return &http.Client{Timeout: 2 * time.Minute}
}

// releaseSums are the files of a release by name with their SHA-256, from its SHA256SUMS fetched from GitHub and
// checked: signed with the key of the release certificate the state names (its SHA-256).
func (a *App) releaseSums(ctx context.Context, tag, release string) (map[string]string, error) {
	got := map[string][]byte{}
	for _, name := range []string{"SHA256SUMS", "SHA256SUMS.sig", "release-certificate.cer"} {
		u := a.releasesURL() + "/" + url.PathEscape(tag) + "/" + name
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		resp, err := a.releasesHTTP().Do(req)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, verify.MaxSums+1))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK || len(b) > verify.MaxSums {
			return nil, fmt.Errorf("%s: %s", name, resp.Status)
		}
		got[name] = b
	}
	if verify.CertHash(got["release-certificate.cer"]) != release {
		return nil, fmt.Errorf("its release certificate (%s) isn't the one the state names", verify.CertHash(got["release-certificate.cer"])[:16])
	}
	return verify.VerifyRelease(got["SHA256SUMS"], got["SHA256SUMS.sig"], got["release-certificate.cer"])
}

// checkVersions checks the versions of the next state (the company's, the groups') whose files change from the
// state before, or all of them when its release certificate changes: each file against its release's SHA256SUMS,
// signed with the release certificate the state names. A change that can't be checked isn't signed (decided
// 2026-12-01): a hacked server can't have a version's files swapped under an administrator's signature. A version
// that names no files is only said (its computers take none).
func (a *App) checkVersions(ctx context.Context, old, next *verify.State) error {
	type version struct {
		who, name string
		files     map[string]string
		before    *verify.GroupVersion
	}
	vs := []version{{"", next.Version.Name, next.Version.Files, nil}}
	if old != nil {
		vs[0].before = &verify.GroupVersion{Name: old.Version.Name, Files: old.Version.Files}
	}
	for _, g := range slices.Sorted(maps.Keys(next.Version.Groups)) {
		v := version{g, next.Version.Groups[g].Name, next.Version.Groups[g].Files, nil}
		if old != nil {
			if b, ok := old.Version.Groups[g]; ok {
				v.before = &b
			}
		}
		vs = append(vs, v)
	}
	releaseChanged := old == nil || old.Release != next.Release
	checked := map[string]map[string]string{}
	for _, v := range vs {
		if len(v.files) == 0 {
			if v.before == nil || v.before.Name != v.name || len(v.before.Files) != 0 {
				a.say("state.versionnofiles", show.Visible(v.name))
			}
			continue
		}
		if !releaseChanged && v.before != nil && v.before.Name == v.name && maps.Equal(v.before.Files, v.files) {
			continue // signed before, checked then
		}
		sums, ok := checked[v.name]
		if !ok {
			var err error
			if sums, err = a.releaseSums(ctx, v.name, next.Release); err != nil {
				return a.fail("err.release", show.Visible(v.name), show.Clip(err.Error(), 300))
			}
			checked[v.name] = sums
		}
		for _, name := range slices.Sorted(maps.Keys(v.files)) {
			if sums[name] != v.files[name] {
				return a.fail("err.releasefile", show.Visible(v.name), show.Visible(name))
			}
		}
	}
	if len(checked) > 0 {
		a.say("state.releasechecked", strings.Join(slices.Sorted(maps.Keys(checked)), ", "), next.Release[:16])
	}
	return nil
}
