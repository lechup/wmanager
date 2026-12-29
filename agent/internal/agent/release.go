package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/verify"
)

// The payload's update (stage 6c, docs/agent.md "Updates"): the version the verified state names for this computer,
// its ZIP fetched from the server and checked three ways before anything takes it: its hash the one the state signs,
// SHA256SUMS naming the same, and SHA256SUMS signed with the release certificate the state names. Kept in the agent's
// own folder (ReleasesFolder\<tag>\), where only administrators and SYSTEM write; the payload installs it at its next
// scheduled update (wmanager-agent verify names it: Copy.ReleaseZip), as its self-update installed one before.

// ReleasesFolder is where the agent keeps the release its state names, checked.
const ReleasesFolder = "releases"

// releaseRetry is how long a release that couldn't be fetched or checked waits before it is tried again;
// releaseBusy, give or take a half (jitter), one the server was too busy to send (429: its places for releases' files
// taken, as in a rollout), so that a fleet's rollout takes minutes more, not hours, and isn't asked for all at once.
const (
	releaseRetry = time.Hour
	releaseBusy  = 5 * time.Minute
)

// retry is a release's file that couldn't be fetched or checked: of which version, and when it is tried again.
type retry struct {
	version string
	at      time.Time
}

// waits says whether the version's file waits still, at now.
func (r retry) waits(version string, now time.Time) bool {
	return !r.at.IsZero() && r.version == version && now.Before(r.at)
}

// releaseWait is how long a release whose fetch failed with err waits before it is tried again.
func releaseWait(err error) time.Duration {
	var ce *client.Error
	if errors.As(err, &ce) && ce.Status == http.StatusTooManyRequests {
		return jitter(releaseBusy)
	}
	return releaseRetry
}

// ReleaseZip is the payload's ZIP of a release.
func ReleaseZip(tag string) string { return "wmanager-" + tag + ".zip" }

// releasePath is where the agent keeps the payload's ZIP of a version.
func releasePath(dir, tag string) string {
	return filepath.Join(dir, ReleasesFolder, tag, ReleaseZip(tag))
}

// keptRelease is the path of the payload's ZIP of the version given, kept and whole (its hash the one given), or "".
func keptRelease(dir string, v verify.GroupVersion) string {
	want := v.Files[ReleaseZip(v.Name)]
	if v.Name == "" || want == "" {
		return ""
	}
	p := releasePath(dir, v.Name)
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil || hex.EncodeToString(h.Sum(nil)) != want {
		return ""
	}
	return p
}

// prepareRelease fetches and checks the payload's ZIP of the version the state held names for this computer, if it
// isn't kept yet; the others kept go. One that fails waits releaseWait.
func (a *Agent) prepareRelease(ctx context.Context) {
	v := a.view.Load()
	if v == nil || v.state == nil || a.Dir == "" {
		return
	}
	st := v.state
	ver := st.ViewOf(a.Identity.Computer).Version
	if ver.Files[ReleaseZip(ver.Name)] == "" || keptRelease(a.Dir, ver) != "" {
		return
	}
	if a.zipRetry.waits(ver.Name, a.now()) {
		return
	}
	if err := a.fetchRelease(ctx, st, ver); err != nil {
		wait := releaseWait(err)
		if ctx.Err() == nil {
			a.Log.Warn("the version's release couldn't be fetched or checked; trying again later", "version", ver.Name,
				"err", err, "in", wait.Round(time.Second))
		}
		a.zipRetry = retry{ver.Name, a.now().Add(wait)}
		return
	}
	a.zipRetry = retry{}
	a.Log.Info("the version's release is fetched and checked: the payload installs it at its next update", "version", ver.Name)
}

func (a *Agent) fetchRelease(ctx context.Context, st *verify.State, ver verify.GroupVersion) error {
	if err := a.fetchReleaseFile(ctx, st, ver, ReleaseZip(ver.Name)); err != nil {
		return err
	}
	// The releases of versions before go: one is kept, the state's
	entries, _ := os.ReadDir(filepath.Join(a.Dir, ReleasesFolder))
	for _, e := range entries {
		if e.Name() != ver.Name {
			os.RemoveAll(filepath.Join(a.Dir, ReleasesFolder, e.Name()))
		}
	}
	return nil
}

// fetchReleaseFile fetches a file of the version's release into ReleasesFolder\<tag>\, kept only when the release
// certificate is the one the state names, SHA256SUMS is signed with its key, and the file is the one the state and
// SHA256SUMS name.
func (a *Agent) fetchReleaseFile(ctx context.Context, st *verify.State, ver verify.GroupVersion, file string) error {
	small := map[string][]byte{}
	for _, name := range []string{"SHA256SUMS", "SHA256SUMS.sig", "release-certificate.cer"} {
		var b bytes.Buffer
		if _, err := a.Client.ReleaseFile(ctx, ver.Name, name, verify.MaxSums, &b); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		small[name] = b.Bytes()
	}
	cert := small["release-certificate.cer"]
	if verify.CertHash(cert) != st.Release {
		return errors.New("the release's certificate isn't the one the state names")
	}
	sums, err := verify.VerifyRelease(small["SHA256SUMS"], small["SHA256SUMS.sig"], cert)
	if err != nil {
		return err
	}
	zip, want := file, ver.Files[file]
	if want == "" || sums[zip] != want {
		return fmt.Errorf("the release's SHA256SUMS doesn't name the %s the state names", file)
	}
	dir := filepath.Join(a.Dir, ReleasesFolder, ver.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, zip+".part")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = a.Client.ReleaseFile(ctx, ver.Name, zip, client.MaxRelease, io.MultiWriter(f, h))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != want {
		err = fmt.Errorf("the %s the server sent isn't the one the state names", file)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, file))
}
