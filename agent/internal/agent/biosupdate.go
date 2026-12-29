package agent

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/agent/internal/firmware"
	"github.com/lechup/wmanager/internal/agentproto"
)

// The BIOS update's file (v1.4, part 33d-1; docs/v1.4.md "Drivers and BIOS"): fetched for the job bios-update's mark
// (biosflash.go, part 33d-2), the agent reads the computer and its maker's catalog again (not the daily reading's copy,
// which the service may be changing), and when it lists a newer BIOS downloads its file from the maker's host, checks
// it against the catalog's hash (SHA-256; Dell's catalog has only an MD5) and its size, has Windows check its
// Authenticode signature, by its maker, and unpacks a Lenovo's package and an HP's SoftPaq (their silent install runs a
// file inside them). All of it goes into a folder of its own in the agent's (SYSTEM's and the administrators' only),
// made anew each time and removed when anything fails: nothing is installed before the restart's notice ends. No BIOS
// password is involved.

// BIOSUpdateDir is the BIOS update's folder in the agent's.
const BIOSUpdateDir = "bios-update"

// biosUpdateWait is how long the command waits for another one's lock of the folder.
const biosUpdateWait = time.Minute

// BIOSUpdate is what bios-update fetch found: the computer's maker and BIOS, and, when its catalog lists a newer one,
// what was fetched of it.
type BIOSUpdate struct {
	Maker   string `json:"maker"`   // "dell", "lenovo", "hp", or "" (no maker's catalog)
	Current string `json:"current"` // the computer's BIOS, as Windows gives it
	Newer   bool   `json:"newer"`   // its catalog lists a newer one, fetched and checked
	// The newer one
	Name       string `json:"name,omitzero"`
	Version    string `json:"version,omitzero"`
	Released   string `json:"released,omitzero"`
	Importance string `json:"importance,omitzero"`
	File       string `json:"file,omitzero"`    // the file downloaded and checked
	Dir        string `json:"dir,omitzero"`     // where its install runs: the file's folder, or the one it was unpacked into
	Install    string `json:"install,omitzero"` // the catalog's silent install ("": Dell's, whose file runs as it is)
	// What the install runs: the program's path (Dell's: the file) and its arguments (firmware.InstallArgs: the
	// catalog's, Lenovo's %PACKAGEPATH% the folder, without the maker's own restart; Dell's silent switches and log)
	Program   string `json:"program,omitzero"`
	Arguments string `json:"arguments,omitzero"`
}

// lockBIOSUpdate takes the folder's lock (none in the tests' agents).
func (a *Agent) lockBIOSUpdate() (func(), error) {
	if a.LockBIOSUpdate == nil {
		return func() {}, nil
	}
	return a.LockBIOSUpdate(biosUpdateWait)
}

// FetchBIOSUpdate fetches and checks the newer BIOS the computer's catalog lists (Newer false: none, the folder
// removed), whatever the mark.
func (a *Agent) FetchBIOSUpdate(ctx context.Context) (BIOSUpdate, error) {
	if a.ReadComputer == nil || a.CheckSigned == nil {
		return BIOSUpdate{}, errors.New("no BIOS update fetched on this system")
	}
	unlock, err := a.lockBIOSUpdate()
	if err != nil {
		return BIOSUpdate{}, err
	}
	defer unlock()
	return a.fetchBIOS(ctx)
}

// fetchBIOS is FetchBIOSUpdate's, its lock held.
func (a *Agent) fetchBIOS(ctx context.Context) (BIOSUpdate, error) {
	dir := filepath.Join(a.Dir, BIOSUpdateDir)
	if err := os.RemoveAll(dir); err != nil {
		return BIOSUpdate{}, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return BIOSUpdate{}, err
	}
	out, err := a.fetchBIOSUpdate(ctx, dir)
	if err != nil || !out.Newer {
		if rerr := os.RemoveAll(dir); err == nil {
			err = rerr
		}
	}
	return out, err
}

func (a *Agent) fetchBIOSUpdate(ctx context.Context, dir string) (BIOSUpdate, error) {
	c, err := a.ReadComputer(ctx)
	if err != nil {
		return BIOSUpdate{}, fmt.Errorf("the computer not read: %w", err)
	}
	out := BIOSUpdate{Maker: c.Maker, Current: clipText(c.BIOS, agentproto.MaxFirmwareText)}
	if c.Maker == "" {
		return out, nil
	}
	urls, err := firmware.CatalogURLs(c)
	if err != nil && !errors.Is(err, firmware.ErrComputer) {
		return out, err
	}
	hc := a.firmwareClient()
	defer hc.CloseIdleConnections()
	kept := filepath.Join(dir, "catalog.cab")
	limit := int64(firmware.MaxCabinet)
	if c.Maker == firmware.Lenovo {
		kept, limit = filepath.Join(dir, "catalog.xml"), firmware.MaxLenovoList
	}
	var r firmware.Result
	for _, url := range urls {
		_, err := a.download(ctx, hc, url, "", "", kept, limit)
		if errors.Is(err, errNotListed) {
			continue
		} else if err != nil {
			return out, err
		}
		if r, err = a.matchCatalog(ctx, hc, c, kept, dir); err != nil {
			return out, err
		}
		break
	}
	if err := os.Remove(kept); err != nil && !errors.Is(err, os.ErrNotExist) {
		return out, err
	}
	if r.Latest == nil || !r.Newer {
		return out, nil
	}
	u := *r.Latest
	name, err := firmware.FileName(u)
	if err != nil {
		return out, err
	}
	file := filepath.Join(dir, name)
	if err := a.fetchFile(ctx, hc, u, file); err != nil {
		return out, err
	}
	if err := a.CheckSigned(ctx, file, firmware.FileSigners(c.Maker)); err != nil {
		return out, fmt.Errorf("%s: %w", name, err)
	}
	run := dir
	unpacked := filepath.Join(dir, "unpacked")
	args, unpack, err := firmware.UnpackArgs(c.Maker, u, name, unpacked)
	if err != nil {
		return out, err
	}
	program, arguments := name, ""
	if u.Install != "" {
		if program, arguments, err = firmware.Install(u.Install, unpacked); err != nil {
			return out, err
		}
	} else if unpack {
		return out, fmt.Errorf("%s: no install in its catalog", name)
	}
	if unpack {
		if a.RunUnpack == nil {
			return out, errors.New("no maker's file unpacked on this system")
		}
		code, err := a.RunUnpack(ctx, dir, file, args)
		if err != nil {
			return out, fmt.Errorf("%s not unpacked: %w", name, err)
		} else if !firmware.Unpacked(c.Maker, code) {
			return out, fmt.Errorf("%s not unpacked: exit code %d", name, code)
		}
		run = unpacked
	}
	// What its install runs is there (the package's own; a Dell's, the file)
	program = filepath.Join(run, program)
	if fi, err := os.Stat(program); err != nil || !fi.Mode().IsRegular() {
		return out, fmt.Errorf("%s: its install's program %s isn't in its package", name, filepath.Base(program))
	}
	// The catalog's texts clipped as the inventory's (a Lenovo's descriptor may be 1 MB): they go to the record, the
	// log, the state told the server and the installer's command line
	out.Newer, out.Released, out.Importance = true, u.Released, u.Importance
	out.Name, out.Version = clipText(u.Name, agentproto.MaxFirmwareText), clipText(u.Version, agentproto.MaxFirmwareText)
	out.File, out.Dir, out.Install, out.Program = file, run, u.Install, program
	out.Arguments = firmware.InstallArgs(c.Maker, arguments, dir)
	return out, nil
}

// fetchFile downloads an update's file from its maker's host into file: at most firmware.MaxFile bytes, its size and
// hash the catalog's.
func (a *Agent) fetchFile(ctx context.Context, hc *http.Client, u firmware.Update, file string) error {
	var h hash.Hash
	var want string
	switch {
	case u.SHA256 != "":
		h, want = sha256.New(), u.SHA256
	case u.MD5 != "":
		h, want = md5.New(), u.MD5
	default:
		return fmt.Errorf("%s: no hash in its catalog", u.URL)
	}
	// Not the catalogs' time (the client's Timeout, firmwareTimeout), which a file of a hundred MB on a slow link
	// doesn't come within: as long as it keeps coming (fileStall at most between two parts) and comes at
	// client.MinPace on average after fileFirst, the command's own time (its context) the most
	fc := *hc
	fc.Timeout = 0
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stall := time.AfterFunc(time.Minute+fileStall, func() { cancel(errFileStalled) })
	defer stall.Stop()
	failed := func(err error) error {
		if c := context.Cause(ctx); errors.Is(c, errFileStalled) || errors.Is(c, errFileSlow) {
			return fmt.Errorf("%s: %w", u.URL, c)
		}
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.URL, nil)
	if err != nil {
		return err
	}
	resp, err := fc.Do(req)
	if err != nil {
		return failed(err)
	}
	defer resp.Body.Close()
	stall.Reset(fileStall)
	switch {
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("%s: %s", u.URL, resp.Status)
	case resp.ContentLength > firmware.MaxFile:
		return fmt.Errorf("%s: %d bytes, more than a BIOS file is", u.URL, resp.ContentLength)
	case u.Size > 0 && resp.ContentLength >= 0 && resp.ContentLength != u.Size:
		return fmt.Errorf("%s: %d bytes, not its catalog's %d", u.URL, resp.ContentLength, u.Size)
	}
	size := resp.ContentLength
	if size < 0 {
		size = u.Size
	}
	all := time.AfterFunc(fileFirst+time.Duration(size/client.MinPace)*time.Second, func() { cancel(errFileSlow) })
	defer all.Stop()
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	body := &stalling{r: resp.Body, stall: stall}
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, firmware.MaxFile+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		return failed(err)
	case n > firmware.MaxFile:
		return fmt.Errorf("%s: more than %d bytes, more than a BIOS file is", u.URL, int64(firmware.MaxFile))
	case u.Size > 0 && n != u.Size:
		return fmt.Errorf("%s: %d bytes, not its catalog's %d", u.URL, n, u.Size)
	case hex.EncodeToString(h.Sum(nil)) != want:
		return fmt.Errorf("%s: its hash isn't its catalog's", u.URL)
	}
	return nil
}

// A BIOS file's download's bounds (fetchFile): fileStall at most between two parts (its answer a minute more), and
// fileFirst beyond its size at client.MinPace in all.
var (
	fileStall = time.Minute
	fileFirst = 10 * time.Minute
)

var (
	errFileStalled = errors.New("the file stopped coming")
	errFileSlow    = errors.New("the file came too slowly")
)

// stalling reads a file's body, putting its stall timer off each time a part comes.
type stalling struct {
	r     io.Reader
	stall *time.Timer
}

func (s *stalling) Read(b []byte) (int, error) {
	n, err := s.r.Read(b)
	if n > 0 {
		s.stall.Reset(fileStall)
	}
	return n, err
}

// ClearBIOSUpdate drops the job's mark, removes the BIOS update's folder and forgets an install that ran (bios-update
// clear, an administrator's way out): no restart is made for it (BitLocker resumes after the next one by itself).
func (a *Agent) ClearBIOSUpdate() error {
	unlock, err := a.lockBIOSUpdate()
	if err != nil {
		return err
	}
	defer unlock()
	if rec := a.biosRecord(); rec.Marked() || !rec.ran().IsZero() {
		rec.InstallingAt, rec.BootKey, rec.Restarts, rec.FlashedAt, rec.Flashed = time.Time{}, false, 0, time.Time{}, ""
		return errors.Join(a.dropBIOSMark(&rec, "cleared"), write(a.Dir, BIOSUpdateFile, rec))
	}
	return os.RemoveAll(filepath.Join(a.Dir, BIOSUpdateDir))
}
