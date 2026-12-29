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
// the way a new certificate reached the computers before. It doesn't go back: a release's signed SHA256SUMS is taken
// only under its own tag, and a release older than the newest installed here (or than this program's own tag, when
// its build compiled one in) only with -older.

// ReleaseCert is the SHA-256 of the release certificate wmanager-sign trusts for its own updates: "" until the
// maintainer makes the release key (docs/releases.md), and updates are refused until then.
const ReleaseCert = ""

// ReleasesAPI is where the newest release is asked for.
const ReleasesAPI = "https://api.github.com/repos/lechup/wmanager/releases/latest"

// NextCert is the release certificate a release names for the releases after it (a new release key).
const NextCert = "next-release-certificate.cer"

// releaseTag is a release's tag.
var releaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

// Version is this program's release tag when its build compiled one in (-ldflags
// "-X github.com/lechup/wmanager/sign/internal/app.Version=<tag>"), "" otherwise: `update` takes no release older
// than it.
var Version = ""

// compareTags orders two release tags (releaseTag) as versions: major, minor and patch as numbers; a tag with a
// suffix (v2.1.0-rc1) before the same one without; two suffixes by their dot-separated parts, numbers as numbers and
// before words, as semantic versioning orders them. "" is before every tag.
func compareTags(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return -1
	case b == "":
		return 1
	}
	av, apre, _ := strings.Cut(a[1:], "-")
	bv, bpre, _ := strings.Cut(b[1:], "-")
	an, bn := strings.Split(av, "."), strings.Split(bv, ".")
	for i := range an {
		if c := compareNumbers(an[i], bn[i]); c != 0 {
			return c
		}
	}
	switch {
	case apre == bpre:
		return 0
	case apre == "":
		return 1
	case bpre == "":
		return -1
	}
	ap, bp := strings.Split(apre, "."), strings.Split(bpre, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		anum, bnum := isNumber(ap[i]), isNumber(bp[i])
		c := 0
		switch {
		case anum && bnum:
			c = compareNumbers(ap[i], bp[i])
		case anum:
			c = -1
		case bnum:
			c = 1
		default:
			c = strings.Compare(ap[i], bp[i])
		}
		if c != 0 {
			return c
		}
	}
	return len(ap) - len(bp)
}

// compareNumbers orders two numbers written in decimal, of any length.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}

func isNumber(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// installedRelease is the newest release known to be installed here: the one kept in the folder, or this program's
// own tag when it is newer; "" for none.
func (a *App) installedRelease() (string, error) {
	kept, err := a.Home.InstalledRelease()
	if err != nil {
		return "", err
	}
	if !releaseTag.MatchString(kept) {
		kept = ""
	}
	if releaseTag.MatchString(Version) && compareTags(Version, kept) > 0 {
		return Version, nil
	}
	return kept, nil
}

// keepInstalled keeps a release as the newest installed, when it is newer than the one kept.
func (a *App) keepInstalled(tag string) error {
	kept, err := a.Home.InstalledRelease()
	if err != nil {
		return err
	}
	if releaseTag.MatchString(kept) && compareTags(tag, kept) <= 0 {
		return nil
	}
	return a.Home.SetInstalledRelease(tag)
}

// trustedRelease is the release certificate trusted now (its SHA-256): the one an installed release named next
// (Home.TrustedRelease), or the one compiled in.
func (a *App) trustedRelease() (string, error) {
	if h, err := a.Home.TrustedRelease(); err != nil || h != "" {
		return h, err
	}
	if a.TrustedRelease != "" {
		return a.TrustedRelease, nil
	}
	return ReleaseCert, nil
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
// it names is trusted from then on, once its program is in place (or is this one). A release older than the newest
// installed here is refused unless older is set (`update -older`, for a release withdrawn).
func (a *App) update(ctx context.Context, older bool) error {
	trusted, err := a.trustedRelease()
	if err != nil {
		return err
	}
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
	// The signature is over the sums only: they are the tag's when they name its payload's ZIP, as every release's
	// do (tools/sign-release.sh). An older release's signed files under a newer tag aren't taken for it.
	if _, ok := sums["wmanager-"+latest.Tag+".zip"]; !ok {
		return a.fail("err.update", "its SHA256SUMS is not that of release "+latest.Tag)
	}
	newest, err := a.installedRelease()
	if err != nil {
		return err
	}
	// A new release key, named by this one: trusted only once this release is the one here, so an update that fails
	// on the way leaves the old certificate, which this release is signed with, trusted for the next try
	nextCert := ""
	if want, ok := sums[NextCert]; ok {
		next, err := a.getRelease(ctx, base+NextCert, verify.MaxSums)
		if err != nil || verify.CertHash(next) != want {
			return a.fail("err.update", "the next release certificate it names isn't as its SHA256SUMS names it")
		}
		if want != trusted {
			nextCert = want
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
			return a.installed(latest.Tag, nextCert)
		}
	}
	if compareTags(latest.Tag, newest) < 0 && !older {
		return a.fail("err.updateolder", latest.Tag, newest)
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
	return a.installed(latest.Tag, nextCert)
}

// installed keeps what a release installed (or found to be this program) says: it as the newest installed when it
// is newer, and the next release certificate it names ("" for none) as the one trusted from now on.
func (a *App) installed(tag, nextCert string) error {
	if err := a.keepInstalled(tag); err != nil {
		return err
	}
	if nextCert == "" {
		return nil
	}
	if err := a.Home.SetTrustedRelease(nextCert); err != nil {
		return err
	}
	a.say("update.nextcert", tag, nextCert)
	return nil
}
