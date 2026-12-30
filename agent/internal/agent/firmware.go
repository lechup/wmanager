package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lechup/wmanager/agent/internal/firmware"
	"github.com/lechup/wmanager/internal/agentproto"
)

// The BIOS updates the computer's maker lists for it (v1.4, part 33a; docs/v1.4.md "Drivers and BIOS"). Once a day
// the agent reads from Windows what the makers' catalogs are matched with (ReadComputer), gets its maker's catalog
// from the address built in (firmware.CatalogURLs) over HTTPS, a redirect only on the same host, and only when it
// changed (asked with the ETag and the time of the copy kept in its folder), checks a cabinet's Authenticode signature
// and unpacks it (Unpack: Windows' own), and finds the newest BIOS the catalog lists for the computer (package
// firmware). What it found goes into the inventory's now.firmware as the next report is given (the payload's, daily),
// the last reading's error into errors.firmware. An isolated computer reads none (its firewall would refuse the
// makers' hosts).

// FirmwareFile is what the last reading found, in the agent's folder; the catalog kept is in its firmware folder.
const FirmwareFile = "firmware.json"

const (
	// FirmwareEvery is how often the maker's catalog is read.
	FirmwareEvery = 24 * time.Hour
	// firmwareFirst: the first reading after the agent starts waits up to it, spread (computers started together)
	firmwareFirst = 10 * time.Minute
	// firmwareRetry is the wait after a reading failed, doubled after each failure up to firmwareRetryMost
	firmwareRetry     = 15 * time.Minute
	firmwareRetryMost = 12 * time.Hour
	firmwareDir       = "firmware"
)

// firmwareTimeout is the longest a catalog's or a descriptor's download takes (a BIOS file has bounds of its own:
// fetchFile).
var firmwareTimeout = 10 * time.Minute

// errOffHost is a redirect from a maker's host to another, or not over HTTPS.
var errOffHost = errors.New("a redirect off the maker's host")

// firmwareState is what the last reading found, kept in FirmwareFile.
type firmwareState struct {
	Tried  time.Time            `json:"tried"`           // the last reading
	Fails  int                  `json:"fails,omitzero"`  // the readings failed since the last that went
	Failed string               `json:"failed,omitzero"` // the last reading's error ("" it went)
	Found  *agentproto.Firmware `json:"found,omitzero"`  // what the last reading that went found (nil: none, or no maker's catalog)
	// Computer is the computer as that reading matched it; URL the catalog it read, kept in the firmware folder with
	// its ETag and Modified (its Last-Modified)
	Computer       firmware.Computer `json:"computer"`
	URL            string            `json:"url,omitzero"`
	ETag, Modified string
}

// firmwareShared is the state found, for the inventory: a copy of the reading's own.
type firmwareShared struct {
	mu    sync.Mutex
	state *firmwareState
}

// clone is a copy of s sharing nothing with it.
func (s firmwareState) clone() *firmwareState {
	if s.Found != nil {
		f := *s.Found
		if f.Latest != nil {
			l := *f.Latest
			f.Latest = &l
		}
		s.Found = &f
	}
	return &s
}

// setFirmware keeps a copy of s for the inventory.
func (a *Agent) setFirmware(s firmwareState) {
	c := s.clone()
	a.firmware.mu.Lock()
	a.firmware.state = c
	a.firmware.mu.Unlock()
}

// firmwareNow is a copy of the state found last (nil: none yet).
func (a *Agent) firmwareNow() *firmwareState {
	a.firmware.mu.Lock()
	defer a.firmware.mu.Unlock()
	if a.firmware.state == nil {
		return nil
	}
	return a.firmware.state.clone()
}

// loadFirmware takes what the last reading found from the folder, for the inventory from the start (Run, before the
// reading's routine starts).
func (a *Agent) loadFirmware() {
	var s firmwareState
	if err := read(a.Dir, FirmwareFile, &s); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.Log.Warn("what the maker's catalog listed isn't readable; reading it again", "err", err)
		s = firmwareState{}
	}
	a.setFirmware(s)
}

// due is when the next reading is: at once without one, FirmwareEvery after one that went, firmwareRetry (doubled
// after each failure) after one that failed.
func (s *firmwareState) due() time.Time {
	switch {
	case s.Tried.IsZero():
		return time.Time{}
	case s.Failed != "":
		return s.Tried.Add(min(firmwareRetry<<min(max(s.Fails-1, 0), 10), firmwareRetryMost))
	}
	return s.Tried.Add(FirmwareEvery)
}

// watchFirmware reads the maker's catalog when due until ctx ends, from the state loadFirmware took.
func (a *Agent) watchFirmware(ctx context.Context) {
	s := firmwareState{}
	if p := a.firmwareNow(); p != nil {
		s = *p
	}
	wait := firmwareWait(s, a.now(), rand.N(firmwareFirst)) // spread: computers started together
	for {
		sleep(ctx, wait)
		if ctx.Err() != nil {
			return
		}
		s, wait = a.firmwareStep(ctx, s)
	}
}

// firmwareWait is how long until the reading after the state s: when it is due, least at least, a day at most (a
// clock set back).
func firmwareWait(s firmwareState, now time.Time, least time.Duration) time.Duration {
	return min(max(s.due().Sub(now), least), FirmwareEvery)
}

// firmwareStep reads the maker's catalog, unless the computer is isolated (tried again firmwareRetry later): the state
// after it, and the wait until the next.
func (a *Agent) firmwareStep(ctx context.Context, s firmwareState) (firmwareState, time.Duration) {
	if a.Isolated != nil {
		if isolated, err := a.Isolated(); err == nil && isolated {
			return s, firmwareRetry
		}
	}
	s = a.readFirmware(ctx, s)
	return s, firmwareWait(s, a.now(), time.Minute)
}

// readFirmware reads the maker's catalog once, keeping what it found in the folder and for the inventory.
func (a *Agent) readFirmware(ctx context.Context, before firmwareState) firmwareState {
	s := before
	s.Tried = a.now().UTC()
	if err := a.findFirmware(ctx, &s); err != nil {
		if ctx.Err() != nil {
			return before
		}
		// The computer as the finding kept was matched, not as read now: a BIOS updated is matched anew next time
		s.Computer = before.Computer
		s.Fails++
		s.Failed = clipText(err.Error(), 300)
		a.Log.Warn("the maker's catalog not read", "err", err, "again in", s.due().Sub(s.Tried).Round(time.Minute))
	} else {
		s.Fails, s.Failed = 0, ""
	}
	if err := write(a.Dir, FirmwareFile, &s); err != nil {
		a.Log.Warn("what the maker's catalog listed not kept", "err", err)
	}
	a.setFirmware(s)
	return s
}

// findFirmware reads the computer and its maker's catalog into s.
func (a *Agent) findFirmware(ctx context.Context, s *firmwareState) error {
	c, err := a.ReadComputer(ctx)
	if err != nil {
		return fmt.Errorf("the computer not read: %w", err)
	}
	same := c == s.Computer && s.Found != nil
	s.Computer = c
	dir := filepath.Join(a.Dir, firmwareDir)
	if c.Maker == "" { // no maker's catalog: the firmware Windows Update offers is what there is
		s.Found, s.URL, s.ETag, s.Modified = nil, "", "", ""
		return os.RemoveAll(dir)
	}
	// One whose catalog can't be looked for (an HP without Windows' version, a Lenovo's model not a machine type) has
	// none listed, as a model its catalog doesn't list
	urls, err := firmware.CatalogURLs(c)
	if err != nil && !errors.Is(err, firmware.ErrComputer) {
		return err
	}
	if i := slices.Index(urls, s.URL); i > 1 { // the one read before next after its own: not every older one each day
		urls = slices.Insert(slices.Delete(urls, i, i+1), 1, s.URL)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "download.*.tmp")); len(left) > 0 { // a power cut's
		for _, f := range left {
			os.Remove(f)
		}
	}
	hc := a.firmwareClient()
	defer hc.CloseIdleConnections()
	kept := filepath.Join(dir, "catalog.cab")
	if firmware.Signers(c.Maker) == nil {
		kept = filepath.Join(dir, "catalog.xml")
	}
	limit := int64(firmware.MaxCabinet)
	if c.Maker == firmware.Lenovo {
		limit = firmware.MaxLenovoList
	}
	now := a.now().UTC().Format(time.RFC3339)
	for _, url := range urls {
		etag, modified := "", ""
		if url == s.URL {
			etag, modified = s.ETag, s.Modified
		}
		got, err := a.download(ctx, hc, url, etag, modified, kept, limit)
		switch {
		case errors.Is(err, errNotListed):
			continue
		case err != nil:
			return err
		case got == nil && same: // not changed, nor has the computer
			f := *s.Found
			f.Checked = now
			s.Found = &f
			return nil
		case got != nil:
			s.URL, s.ETag, s.Modified = url, got.etag, got.modified
		}
		r, err := a.matchCatalog(ctx, hc, c, kept, dir)
		if err != nil {
			s.ETag, s.Modified = "", "" // read again whole next time
			return err
		}
		s.Found = foundOf(c, r, now)
		return nil
	}
	// No catalog of its platform: its model isn't listed
	s.Found, s.URL, s.ETag, s.Modified = foundOf(c, firmware.Result{}, now), "", "", ""
	if err := os.Remove(kept); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// errNotListed is a catalog's address its maker doesn't have (404).
var errNotListed = errors.New("not on the maker's host")

// downloaded is a catalog downloaded anew, with its ETag and Last-Modified.
type downloaded struct{ etag, modified string }

// download gets a catalog into the file kept when it changed since its ETag and time (nil: it didn't, the file kept
// as it was), at most limit bytes; errNotListed when its maker has none there.
func (a *Agent) download(ctx context.Context, hc *http.Client, url, etag, modified, kept string, limit int64) (*downloaded, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(kept); err == nil {
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		if modified != "" {
			req.Header.Set("If-Modified-Since", modified) // Dell's host answers only this one
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && (etag != "" || modified != ""):
		return nil, nil
	case resp.StatusCode == http.StatusNotFound:
		return nil, errNotListed
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	case resp.ContentLength > limit:
		return nil, fmt.Errorf("%s: %d bytes, more than its maker's catalog could be", url, resp.ContentLength)
	}
	f, err := os.CreateTemp(filepath.Dir(kept), "download.*.tmp")
	if err != nil {
		return nil, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	n, err := io.Copy(f, io.LimitReader(resp.Body, limit+1))
	if err == nil && n > limit {
		err = fmt.Errorf("%s: more than %d bytes, more than its maker's catalog could be", url, limit)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, kept); err != nil {
		return nil, err
	}
	return &downloaded{etag: validator(resp.Header.Get("ETag")), modified: validator(resp.Header.Get("Last-Modified"))}, nil
}

// maxValidator is the longest ETag or Last-Modified kept: a host's own are far shorter.
const maxValidator = 256

// validator is an ETag or a Last-Modified as kept: "" when longer than maxValidator.
func validator(v string) string {
	if len(v) > maxValidator {
		return ""
	}
	return v
}

// descriptor gets a Lenovo package's descriptor, at most firmware.MaxDescriptor bytes (one larger: an error, which
// Lenovo's own reading tells).
func descriptor(ctx context.Context, hc *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, firmware.MaxDescriptor+1))
}

// firmwareClient is the client the catalogs are got with: the agent's transport (FirmwareTransport when set),
// following a redirect only over HTTPS on the same host.
func (a *Agent) firmwareClient() *http.Client {
	t := a.FirmwareTransport
	if t == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = time.Minute
		t = tr
	}
	return &http.Client{Transport: t, Timeout: firmwareTimeout, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 || r.URL.Scheme != "https" || r.URL.Host != via[0].URL.Host {
			return errOffHost
		}
		return nil
	}}
}

// matchCatalog finds the computer's BIOS in the catalog kept: a cabinet checked and unpacked first.
func (a *Agent) matchCatalog(ctx context.Context, hc *http.Client, c firmware.Computer, kept, dir string) (firmware.Result, error) {
	if c.Maker == firmware.Lenovo {
		f, err := os.Open(kept)
		if err != nil {
			return firmware.Result{}, err
		}
		defer f.Close()
		return c.Lenovo(f, func(url string) ([]byte, error) { return descriptor(ctx, hc, url) })
	}
	if a.Unpack == nil {
		return firmware.Result{}, errors.New("no cabinet unpacked on this system")
	}
	out := filepath.Join(dir, "unpacked")
	if err := os.RemoveAll(out); err != nil {
		return firmware.Result{}, err
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		return firmware.Result{}, err
	}
	defer os.RemoveAll(out)
	if err := a.Unpack(ctx, kept, out, firmware.Signers(c.Maker)); err != nil {
		return firmware.Result{}, err
	}
	files, err := os.ReadDir(out)
	if err != nil {
		return firmware.Result{}, err
	}
	// Its one file, whatever its name (expand.exe names it as the cabinet, not as the cabinet names it)
	if len(files) != 1 || !files[0].Type().IsRegular() {
		return firmware.Result{}, fmt.Errorf("the maker's cabinet holds %d files, not its catalog alone", len(files))
	}
	f, err := os.Open(filepath.Join(out, files[0].Name()))
	if err != nil {
		return firmware.Result{}, err
	}
	defer f.Close()
	if c.Maker == firmware.Dell {
		return c.Dell(f)
	}
	return c.HP(f)
}

// foundOf is what the inventory shows of a catalog's finding.
func foundOf(c firmware.Computer, r firmware.Result, checked string) *agentproto.Firmware {
	f := &agentproto.Firmware{Checked: checked, Maker: c.Maker, BIOS: clipText(c.BIOS, agentproto.MaxFirmwareText)}
	if u := r.Latest; u != nil {
		f.Latest = &agentproto.FirmwareUpdate{Name: clipText(u.Name, agentproto.MaxFirmwareText),
			Version: clipText(u.Version, agentproto.MaxFirmwareText), Released: u.Released, Importance: u.Importance,
			Size: max(u.Size, 0)}
		f.Newer = r.Newer
	}
	return f
}

// clipText is s cut to at most n bytes, not within a character, invalid UTF-8 replaced.
func clipText(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
