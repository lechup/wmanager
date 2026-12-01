package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/verify"
)

// wmanager-sign's own updates (stage 6d, docs/sign.md "Updating wmanager-sign", decided 2026-12-01): it takes a
// release only signed with the release certificate it trusts. That one is compiled in (ReleaseCert, published in the
// README and docs/releases.md: the first download is checked by hand against it), or the one a release signed with
// it named next (next-release-certificate.cer in its SHA256SUMS), kept in its folder: a new release key reaches it
// the way a new certificate reached the computers before.

// ReleaseCert is the SHA-256 of the release certificate wmanager-sign trusts for its own updates: "" until the
// maintainer makes the release key (docs/releases.md), and updates are refused until then.
const ReleaseCert = ""

// ReleasesAPI is where the newest release is asked for.
const ReleasesAPI = "https://api.github.com/repos/lechup/wmanager/releases/latest"

// NextCert is the release certificate a release names for the releases after it (a new release key).
const NextCert = "next-release-certificate.cer"

// releaseTag is a release's tag.
var releaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

// trustFile keeps the release certificate trusted after one named it next.
const trustFile = "release-certificate"

// trustedRelease is the release certificate trusted now (its SHA-256): the one a release named next, or the one
// compiled in.
func (a *App) trustedRelease() string {
	if b, err := os.ReadFile(filepath.Join(a.Home.Dir, trustFile)); err == nil {
		if h := strings.TrimSpace(string(b)); len(h) == 64 {
			return h
		}
	}
	if a.TrustedRelease != "" {
		return a.TrustedRelease
	}
	return ReleaseCert
}

// ownProgram is wmanager-sign's own program in a release, for this computer; "" for one a release has none of.
func ownProgram() string {
	switch {
	case runtime.GOOS == "windows" && runtime.GOARCH == "amd64":
		return "wmanager-sign.exe"
	case runtime.GOOS == "linux" && runtime.GOARCH == "amd64":
		return "wmanager-sign-linux-amd64"
	}
	return ""
}

func (a *App) getRelease(ctx context.Context, u string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := a.releasesHTTP().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || int64(len(b)) > max {
		return nil, fmt.Errorf("%s: %s", u, resp.Status)
	}
	return b, nil
}

// update is `wmanager-sign update`: the newest release's wmanager-sign, when it isn't this one, checked against its
// SHA256SUMS signed with the release certificate trusted, put in place of this program; a next release certificate
// it names is trusted from then on.
func (a *App) update(ctx context.Context) error {
	trusted := a.trustedRelease()
	if trusted == "" {
		return a.fail("err.notrust")
	}
	program := ownProgram()
	if program == "" {
		return a.fail("err.noprogram", runtime.GOOS+"/"+runtime.GOARCH)
	}
	api := a.ReleasesAPI
	if api == "" {
		api = ReleasesAPI
	}
	b, err := a.getRelease(ctx, api, 1<<20)
	if err != nil {
		return a.fail("err.update", show.Clip(err.Error(), 300))
	}
	var latest struct {
		Tag string `json:"tag_name"`
	}
	if err := json.Unmarshal(b, &latest); err != nil || !releaseTag.MatchString(latest.Tag) {
		return a.fail("err.update", "the newest release isn't named as one")
	}
	base := a.releasesURL() + "/" + url.PathEscape(latest.Tag) + "/"
	got := map[string][]byte{}
	for _, name := range []string{"SHA256SUMS", "SHA256SUMS.sig", "release-certificate.cer"} {
		if got[name], err = a.getRelease(ctx, base+name, verify.MaxSums); err != nil {
			return a.fail("err.update", show.Clip(err.Error(), 300))
		}
	}
	if verify.CertHash(got["release-certificate.cer"]) != trusted {
		return a.fail("err.updatecert", latest.Tag, verify.CertHash(got["release-certificate.cer"])[:16], trusted[:16])
	}
	sums, err := verify.VerifyRelease(got["SHA256SUMS"], got["SHA256SUMS.sig"], got["release-certificate.cer"])
	if err != nil {
		return a.fail("err.update", err.Error())
	}
	// A new release key, named by this one
	if want, ok := sums[NextCert]; ok {
		next, err := a.getRelease(ctx, base+NextCert, verify.MaxSums)
		if err != nil || verify.CertHash(next) != want {
			return a.fail("err.update", "the next release certificate it names isn't as its SHA256SUMS names it")
		}
		if want != trusted {
			if err := os.WriteFile(filepath.Join(a.Home.Dir, trustFile), []byte(want+"\n"), 0o600); err != nil {
				return err
			}
			a.say("update.nextcert", latest.Tag, want)
		}
	}
	want, ok := sums[program]
	if !ok {
		return a.fail("err.noprogram", program)
	}
	exe := a.Exe
	if exe == "" {
		if exe, err = os.Executable(); err != nil {
			return err
		}
	}
	if have, err := os.ReadFile(exe); err == nil {
		if h := sha256.Sum256(have); hex.EncodeToString(h[:]) == want {
			a.say("update.current", latest.Tag)
			return nil
		}
	}
	prog, err := a.getRelease(ctx, base+program, 128<<20)
	if err != nil {
		return a.fail("err.update", show.Clip(err.Error(), 300))
	}
	if h := sha256.Sum256(prog); hex.EncodeToString(h[:]) != want {
		return a.fail("err.update", program+" isn't as its signed SHA256SUMS names it")
	}
	// In place: written beside it, the running one moved aside (Windows lets a running program be renamed, not
	// overwritten), the new one renamed into its place
	next := exe + ".new"
	if err := os.WriteFile(next, prog, 0o755); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		old := exe + ".old"
		os.Remove(old)
		if err := os.Rename(exe, old); err != nil {
			os.Remove(next)
			return err
		}
	}
	if err := os.Rename(next, exe); err != nil {
		return err
	}
	a.say("update.done", latest.Tag)
	return nil
}
