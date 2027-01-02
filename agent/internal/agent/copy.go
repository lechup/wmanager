package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/verify"
)

// The verified copy (docs/state.md, "On the computer"): the state the agent holds, with every file its groups
// name, fetched, checked against its hash and written to a folder of its own, which the payload reads only after
// wmanager-agent verify checks it. The state held and the state applied are two things: a server that withholds
// the files keeps the computer on the state it applied before, and the agent asks again.
//
//	<Managed>\state.json      the signed state, as the agent took it
//	<Managed>\files\<path>    each file of the state the computer's groups name

// Names of the copy and of the record of it.
const (
	AppliedFile = "applied.json" // in the agent's folder, where putting an old copy back can't change it
	StateFile   = "state.json"
	FilesFolder = "files"
)

// Applied is the state the verified copy holds: its statement's hash (the SHA-256 of the signed bytes, hex) and
// position.
type Applied struct {
	Hash   string `json:"hash"`
	Admins int64  `json:"admins"`
	Serial int64  `json:"serial"`
}

// ErrCopy is a verified copy that doesn't check: the payload acts on nothing of it.
var ErrCopy = errors.New("the verified copy doesn't check")

func statementHash(s verify.Signed) string {
	h := sha256.Sum256(s.Statement)
	return hex.EncodeToString(h[:])
}

// Due says whether the state held isn't the one applied yet, or the copy isn't the one applied any more (removed,
// or put in its place by something else, today's payload say).
func (a *Agent) Due() bool {
	if a.Held.State == nil || a.Managed == "" {
		return false
	}
	var ap Applied
	if read(a.Dir, AppliedFile, &ap) != nil || ap.Hash != statementHash(*a.Held.State) {
		return true
	}
	if a.secretsHash() != ap.Hash { // the secrets of the state applied are fetched with it: removed, written again
		return true
	}
	raw, err := os.ReadFile(filepath.Join(a.Managed, StateFile))
	if err != nil {
		return true
	}
	var s verify.Signed
	return json.Unmarshal(raw, &s) != nil || statementHash(s) != ap.Hash
}

// Apply writes the verified copy of the state held, when it isn't the one applied: every file the computer's groups
// name, kept from an attempt before or taken from the copy before when either has it unchanged, else fetched from
// the server, each checked against its hash; then the copy is put in the place of the one before, whole (under
// SwapLock), and recorded as applied. Until then the copy before stays. It says whether it wrote one. A file that
// can't be fetched leaves those fetched before it in managed.new, for the next attempt: a server withholding one
// file can't have the others fetched again and again.
func (a *Agent) Apply(ctx context.Context) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.Due() {
		return false, nil
	}
	held := *a.Held.State
	st, err := verify.ParseState(held.Statement) // checked when taken, and again when the agent started
	if err != nil {
		return false, err
	}
	files := st.FilesOf(st.ViewOf(a.Identity.Computer))
	a.restore()
	a.clean()
	before := a.copyFiles()
	stage := a.Managed + ".new"
	if err := a.makeDir(stage); err != nil { // what an attempt before left in it stays, checked again as it is taken
		return false, err
	}
	os.Remove(filepath.Join(stage, StateFile)) // a stage is never the state applied before it is swapped in
	if err := prune(filepath.Join(stage, FilesFolder), files); err != nil {
		return false, err
	}
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if err := a.place(ctx, stage, p, files[p], before[p]); err != nil {
			return false, fmt.Errorf("%s: %w", p, err)
		}
	}
	raw, err := json.Marshal(held, json.Deterministic(true))
	if err != nil {
		return false, err
	}
	// The secrets' values come with the files, kept once the copy is in place: until then the copy before keeps its own
	secrets, err := a.sealSecrets(ctx, st, statementHash(held))
	if err != nil {
		return false, err
	}
	if err := writeFile(filepath.Join(stage, StateFile), raw); err != nil {
		return false, err
	}
	// Swapped whole, under the payload's lock: the copy before moved aside (by a name of its own: a program started
	// from it may still hold it), the new one in its place, the one before removed if it can be
	if a.SwapLock != nil {
		release, err := a.SwapLock()
		if err != nil {
			return false, fmt.Errorf("swapping the copy: %w", err)
		}
		defer release()
	}
	old := fmt.Sprintf("%s.old-%d", a.Managed, time.Now().UnixNano())
	if _, err := os.Lstat(a.Managed); err == nil {
		if err := os.Rename(a.Managed, old); err != nil {
			return false, fmt.Errorf("swapping the copy: %w", err)
		}
	}
	if err := os.Rename(stage, a.Managed); err != nil {
		os.Rename(old, a.Managed)
		return false, fmt.Errorf("swapping the copy: %w", err)
	}
	os.RemoveAll(old)
	if err := writeRaw(a.Dir, SecretsFile, secrets); err != nil {
		return false, fmt.Errorf("%w: %w", ErrKeep, err)
	}
	ap := Applied{Hash: statementHash(held), Admins: st.Admins, Serial: st.Serial}
	if err := write(a.Dir, AppliedFile, &ap); err != nil {
		return false, fmt.Errorf("%w: %w", ErrKeep, err)
	}
	a.Log.Info("state applied", "serial", st.Serial, "admins", st.Admins, "files", len(files))
	return true, nil
}

// restore puts the copy before back when a swap was cut short (the new one not yet in its place): the newest set
// aside.
func (a *Agent) restore() {
	if _, err := os.Lstat(a.Managed); !errors.Is(err, os.ErrNotExist) {
		return
	}
	if olds := a.olds(); len(olds) > 0 {
		os.Rename(olds[len(olds)-1], a.Managed)
	}
}

// clean removes the copies set aside that can be removed now (one a program still held, say).
func (a *Agent) clean() {
	for _, o := range a.olds() {
		os.RemoveAll(o)
	}
}

// olds are the copies set aside, oldest first.
func (a *Agent) olds() []string {
	found, _ := filepath.Glob(a.Managed + ".old-*")
	slices.SortFunc(found, func(x, y string) int {
		var nx, ny int64
		fmt.Sscanf(strings.TrimPrefix(x, a.Managed+".old-"), "%d", &nx)
		fmt.Sscanf(strings.TrimPrefix(y, a.Managed+".old-"), "%d", &ny)
		return cmp.Compare(nx, ny)
	})
	return found
}

// prune removes from a stage's files, before the state's are placed, what the state doesn't name as it is written
// (left by an attempt for another state): a file not named, or named in another case (on NTFS one file, under a
// folder of the old case), and then the folders left empty, a folder where the state has a file among them.
func prune(dir string, files map[string]string) error {
	keep := map[string]bool{}
	for p := range files {
		keep[filepath.FromSlash(p)] = true
	}
	var extra, dirs []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case d.IsDir():
			if p != dir {
				dirs = append(dirs, p)
			}
		case !keep[rel]:
			extra = append(extra, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, p := range extra {
		if err := os.Remove(p); err != nil {
			return err
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- { // the deepest first; one still holding files stays
		os.Remove(dirs[i])
	}
	return nil
}

// copyFiles is the files of the copy there is, by path with their hash, as its state names them (each checked
// again as it is used).
func (a *Agent) copyFiles() map[string]string {
	raw, err := os.ReadFile(filepath.Join(a.Managed, StateFile))
	if err != nil {
		return nil
	}
	var s verify.Signed
	if json.Unmarshal(raw, &s) != nil {
		return nil
	}
	st, err := verify.ParseState(s.Statement)
	if err != nil {
		return nil
	}
	return st.FilesOf(st.ViewOf(a.Identity.Computer))
}

// place writes one file of the new copy: kept when an attempt before wrote it and it still is that file, from the
// copy before when it has it with that hash and it still is that file, else fetched; written whole or not at all,
// and checked against its hash.
func (a *Agent) place(ctx context.Context, stage, path, hash, before string) error {
	dst := filepath.Join(stage, FilesFolder, filepath.FromSlash(path))
	if hashOf(dst) == hash {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".part-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	ok := false
	if before == hash {
		if src, err := os.Open(filepath.Join(a.Managed, FilesFolder, filepath.FromSlash(path))); err == nil {
			h := sha256.New()
			_, err := io.Copy(io.MultiWriter(f, h), src)
			src.Close()
			ok = err == nil && hex.EncodeToString(h.Sum(nil)) == hash
		}
		if !ok {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				f.Close()
				return err
			}
			if err := f.Truncate(0); err != nil {
				f.Close()
				return err
			}
		}
	}
	if !ok {
		if a.Client == nil {
			f.Close()
			return errors.New("no server to fetch it from")
		}
		if _, err := a.Client.File(ctx, hash, f); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// makeDir makes the copy's folder: SYSTEM's and the administrators' only on Windows (MakeDir), what is in it
// inheriting that.
func (a *Agent) makeDir(p string) error {
	if a.MakeDir != nil {
		return a.MakeDir(p)
	}
	return os.MkdirAll(p, 0o700)
}

// hashOf is a file's SHA-256 in hex, or "" when it can't be read.
func hashOf(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeFile(p string, b []byte) error {
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// --- what the payload asks

// Copy is the computer's view of the verified copy, as wmanager-agent verify prints it for the payload: what it
// acts on, and nothing it reads again from the copy's state.json (which could be another state's by then). Each
// file is checked against its hash as it is read.
type Copy struct {
	Hash     string              `json:"hash"` // the state's statement's SHA-256
	Admins   int64               `json:"admins"`
	Serial   int64               `json:"serial"`
	Computer string              `json:"computer"`
	Server   string              `json:"server"` // the server's address, as the state names it (the agent's)
	Name     string              `json:"name"`   // the computer's, as the state lists it ("" when it doesn't yet)
	Listed   bool                `json:"listed"` // the state lists it: it gets the common list, and its own groups
	Groups   []string            `json:"groups"` // in the order their content runs
	Files    map[string]string   `json:"files"`  // by path, under <copy>\files, with their SHA-256
	Version  verify.GroupVersion `json:"version"`
	// ReleaseZip is the payload's ZIP of the version, fetched and checked (stage 6c), for the payload to install at
	// its next update; "" while there is none
	ReleaseZip string          `json:"release_zip,omitempty"`
	Settings   verify.Settings `json:"settings"`
	// Maintenance is the computer's window and the restart's rule (v1.1, requirement 34); none for a state without
	// (v1.0's: no restart by itself)
	Maintenance *CopyMaintenance `json:"maintenance,omitempty"`
	// Secrets are the values kept for the state applied, by name, when asked for (VerifySecrets): the payload's
	// only, read on a pipe, each script getting those it declares. SecretsProblem says why there are none when they
	// can't be read (unsealed by another account than SYSTEM's, say): the rest of the view stands.
	Secrets        map[string]string `json:"secrets,omitempty"`
	SecretsProblem string            `json:"secrets_problem,omitempty"`
}

// CopyMaintenance is a computer's maintenance as the payload reads it: verify.ComputerMaintenance's members, in its
// order, with their JSON names.
type CopyMaintenance struct {
	Restart        bool          `json:"restart"`
	NoticeMinutes  int           `json:"notice_minutes"`
	DeadlineDays   int           `json:"deadline_days"`
	InstallUpdates bool          `json:"install_updates"` // the scheduled update installs Windows' updates
	UpdateDrivers  bool          `json:"update_drivers"`  // drivers too
	Window         verify.Window `json:"window"`
	WindowOf       string        `json:"window_of"` // the group whose window it is, "" for the company's
}

// Verify checks the verified copy in managed for the payload, as the agent checks a state it holds: the agent's
// chain from its first list (the company's), the copy's state signed under the admin list it names, naming this
// server, and the state applied (the record in the agent's folder, which putting an old copy back can't change).
// It returns the computer's view of it. It needs no key: anything that reads the agent's folder may ask.
func Verify(dir, managed string) (*Copy, error) { return VerifySecrets(dir, managed, false, nil) }

// verifiedState is the state of the copy in managed, checked as the payload's view of it is (VerifySecrets): under
// the agent's chain, naming this server, the state applied; with the computer's identity and the statement's hash.
func verifiedState(dir, managed string) (*Identity, *verify.State, string, error) {
	id, err := ReadIdentity(dir)
	if err != nil {
		return nil, nil, "", err
	}
	var held Held
	if err := read(dir, HeldFile, &held); err != nil {
		return nil, nil, "", err
	}
	if len(held.Lists) == 0 {
		return nil, nil, "", fmt.Errorf("%w: no admin list held", ErrCopy)
	}
	chain, err := verify.VerifyChain(verify.Fingerprint(held.Lists[0].Hash()), held.Lists)
	if err != nil {
		return nil, nil, "", fmt.Errorf("%w: %w", ErrCopy, err)
	}
	if chain.CompanyID() != id.Company {
		return nil, nil, "", fmt.Errorf("%w: another company's chain", ErrCopy)
	}
	raw, err := os.ReadFile(filepath.Join(managed, StateFile))
	if err != nil {
		return nil, nil, "", fmt.Errorf("%w: %w", ErrCopy, err)
	}
	var s verify.Signed
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, nil, "", fmt.Errorf("%w: %s: %w", ErrCopy, StateFile, err)
	}
	st, err := chain.CheckState(s)
	if err != nil {
		return nil, nil, "", fmt.Errorf("%w: %w", ErrCopy, err)
	}
	if st.Server != id.Server {
		return nil, nil, "", fmt.Errorf("%w: the state names the server %q, not this one", ErrCopy, st.Server)
	}
	var ap Applied
	if err := read(dir, AppliedFile, &ap); err != nil {
		return nil, nil, "", fmt.Errorf("%w: no state applied: %w", ErrCopy, err)
	}
	if ap.Hash != statementHash(s) {
		return nil, nil, "", fmt.Errorf("%w: it isn't the state applied (an older copy put back?)", ErrCopy)
	}
	return id, st, ap.Hash, nil
}

// VerifySecrets is Verify, with the secrets' values kept for the state applied when withSecrets is set (unsealed by
// unprotect).
func VerifySecrets(dir, managed string, withSecrets bool, unprotect func([]byte) ([]byte, error)) (*Copy, error) {
	id, st, hash, err := verifiedState(dir, managed)
	if err != nil {
		return nil, err
	}
	ap := Applied{Hash: hash}
	v := st.ViewOf(id.Computer)
	c := &Copy{Hash: ap.Hash, Admins: st.Admins, Serial: st.Serial, Computer: id.Computer, Server: st.Server, Listed: v.Listed,
		Groups: v.Groups, Files: st.FilesOf(v), Version: v.Version, Settings: st.Settings}
	if m := v.Maintenance; m != nil {
		cm := CopyMaintenance(*m) // the same members: one added to one only doesn't compile
		c.Maintenance = &cm
	}
	if c.Groups == nil {
		c.Groups = []string{}
	}
	c.ReleaseZip = keptRelease(dir, v.Version)
	for _, co := range st.Computers {
		if co.ID == id.Computer {
			c.Name = co.Name
		}
	}
	if withSecrets {
		if c.Secrets, err = copySecrets(dir, ap.Hash, unprotect); err != nil {
			c.Secrets, c.SecretsProblem = map[string]string{}, err.Error()
		}
	}
	return c, nil
}
