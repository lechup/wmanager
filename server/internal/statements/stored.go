package statements

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/scriptlines"
	"github.com/lechup/wmanager/library"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// Limits of the files add-file adds: one file, a company's together, the room left on the disk after one, and
// how many arrive at once on the whole server (one a company).
const (
	MaxStored        = 4 << 30
	MaxStoredCompany = 64 << 30
	MinFree          = 2 << 30
	MaxUploads       = 4
)

// Errors of stored files.
var (
	ErrNoStore  = errors.New("statements: files added with add-file need WMANAGER_FILES_DIR")
	ErrFileHash = errors.New("statements: the file doesn't match its hash")
	ErrQuota    = errors.New("statements: the company's files added with add-file would take more than 64 GB, or the disk would be nearly full")
	ErrBusy     = errors.New("statements: too many files are arriving at once, or one of this company's already: try again later")
)

// The uploads under way: at most MaxUploads on the server and one a company, each holding the room it may take,
// so uploads at the same time can't together pass the quota or the free space.
var uploading = struct {
	sync.Mutex
	n        int
	company  map[string]bool
	reserved map[string]int64 // by company
	total    int64
}{company: map[string]bool{}, reserved: map[string]int64{}}

// uploadsDir is where files arrive before they are checked: cleaned when the server starts, so an upload cut
// short by a crash doesn't stay.
func uploadsDir(dir string) string { return filepath.Join(dir, ".uploads") }

// CleanUploads removes what uploads cut short left behind.
func CleanUploads(dir string) error {
	if dir == "" {
		return nil
	}
	if err := os.RemoveAll(uploadsDir(dir)); err != nil {
		return err
	}
	return os.MkdirAll(uploadsDir(dir), 0o700)
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// storedPath is where a company's file is kept: under the company's id, by its hash in hex.
func storedPath(dir, companyID string, hash [32]byte) string {
	return filepath.Join(dir, companyID, hex.EncodeToString(hash[:]))
}

// StoreFile keeps a file added with wmanager-sign add-file by one of the company's administrators, read from r and
// checked against its SHA-256: written aside, then put in its place, so a file kept is always whole. size is the
// size announced (-1 when unknown), refused at once when over a limit.
func StoreFile(ctx context.Context, s *store.Store, dir, accountID, companyID string, want [32]byte, size int64, r io.Reader) (int64, error) {
	if dir == "" {
		return 0, ErrNoStore
	}
	if !uuidRe.MatchString(companyID) {
		return 0, ErrNotMember
	}
	if size > MaxStored {
		return 0, ErrTooLarge
	}
	var used int64
	if err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT coalesce(sum(size), 0) FROM stored_files WHERE company_id = $1`, companyID).Scan(&used)
	}); err != nil {
		return 0, err
	}
	uploading.Lock()
	if uploading.n >= MaxUploads || uploading.company[companyID] {
		uploading.Unlock()
		return 0, ErrBusy
	}
	limit := min(int64(MaxStored), MaxStoredCompany-used)
	if free, ok := freeSpace(dir); ok {
		limit = min(limit, free-MinFree-uploading.total)
	}
	if size >= 0 {
		limit = min(limit, size)
	}
	if limit <= 0 || size > limit {
		uploading.Unlock()
		return 0, ErrQuota
	}
	uploading.n++
	uploading.company[companyID] = true
	uploading.reserved[companyID] = limit
	uploading.total += limit
	uploading.Unlock()
	defer func() {
		uploading.Lock()
		uploading.n--
		delete(uploading.company, companyID)
		uploading.total -= uploading.reserved[companyID]
		delete(uploading.reserved, companyID)
		uploading.Unlock()
	}()
	if err := os.MkdirAll(uploadsDir(dir), 0o700); err != nil {
		return 0, err
	}
	folder := filepath.Join(dir, companyID)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(uploadsDir(dir), "upload-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1))
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		return 0, err
	case n > limit && limit == MaxStored:
		return 0, ErrTooLarge
	case n > limit && size >= 0:
		return 0, ErrFileHash // more than it announced
	case n > limit:
		return 0, ErrQuota
	case [32]byte(h.Sum(nil)) != want:
		return 0, ErrFileHash
	}
	if err := os.Rename(tmp.Name(), storedPath(dir, companyID, want)); err != nil {
		return 0, err
	}
	// The rename kept, before the row says the file is here.
	if d, err := os.Open(folder); err == nil {
		d.Sync()
		d.Close()
	}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO stored_files (company_id, hash, size) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			companyID, want[:], n)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "file.added",
			map[string]any{"hash": hex.EncodeToString(want[:]), "size": n})
		return err
	})
	return n, err
}

// ComputerFile opens a file for a computer of the company: one the newest state (under the newest admin list, the
// one the server offers) gives it (verify.State.FilesOf), or the script of one of its jobs waiting or running, from
// the database or, added with add-file, from dir. Any
// other answers ErrNoFile, the same for a file the server doesn't have: a computer, or a key taken from one, gets
// only its groups' files. A computer marked lost (v1.2, requirement 30) gets only the isolation's script, if its
// groups may run it. It returns the file's size. The state is parsed once and kept (newestParsed): a computer
// applying a state of many files asks for each.
func ComputerFile(ctx context.Context, s *store.Store, dir, companyID, computerID string, lost bool, hash [32]byte) (io.ReadCloser, int64, error) {
	var raw []byte
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
		                           AND admins = (SELECT max(sequence) FROM admin_lists WHERE company_id = $1)
		                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	given := false
	if raw != nil {
		st, err := parsedState(raw)
		if err != nil {
			return nil, 0, err
		}
		view := st.ViewOf(computerID)
		if lost {
			a := st.Action(LostAction)
			given = a != nil && a.MayRun(view.Groups) && st.Files[a.Script] == hex.EncodeToString(hash[:])
		} else {
			given = slices.Contains(slices.Collect(maps.Values(st.FilesOf(view))), hex.EncodeToString(hash[:]))
		}
	}
	if !given && !lost { // or the script of one of its jobs
		if given, err = jobScript(ctx, s, companyID, computerID, hash); err != nil {
			return nil, 0, err
		}
	}
	if !given {
		return nil, 0, ErrNoFile
	}
	var content []byte
	var size int64
	stored := false
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT content FROM files WHERE company_id = $1 AND hash = $2`, companyID, hash[:]).Scan(&content)
		if err == nil {
			size = int64(len(content))
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT size FROM stored_files WHERE company_id = $1 AND hash = $2`, companyID, hash[:]).Scan(&size)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoFile
		}
		stored = true
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	if !stored {
		return io.NopCloser(bytes.NewReader(content)), size, nil
	}
	if dir == "" {
		return nil, 0, ErrNoStore
	}
	f, err := os.Open(storedPath(dir, companyID, hash))
	if err != nil {
		return nil, 0, err
	}
	return f, size, nil
}

// ComputerSecrets are the values of the secrets a computer's scripts declare (# wmanager-secrets, in the scripts its
// groups name in the company's newest state: as the payload reads them) and, for a computer the state lists, of
// its package sources' passwords. Names are taken regardless of case, as the payload takes them, and given as the
// state names them; a value the server lacks (typed in wmanager-sign before it kept values) is left out, the
// script that declares it not run.
func ComputerSecrets(ctx context.Context, s *store.Store, companyID, computerID string) ([]Secret, error) {
	var raw []byte
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
		                           AND admins = (SELECT max(sequence) FROM admin_lists WHERE company_id = $1)
		                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoFile
		}
		return err
	})
	if errors.Is(err, ErrNoFile) {
		return []Secret{}, nil
	}
	if err != nil {
		return nil, err
	}
	st, err := parsedState(raw)
	if err != nil {
		return nil, err
	}
	view := st.ViewOf(computerID)
	declared, err := declaredSecrets(ctx, s, companyID, st, view)
	if err != nil {
		return nil, err
	}
	if view.Listed {
		for _, src := range st.Settings.ChocolateySources {
			if src.PasswordSecret != "" {
				declared[src.PasswordSecret] = true
			}
		}
	}
	out := []Secret{}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, name := range slices.Sorted(maps.Keys(declared)) {
			h, err := hex.DecodeString(st.Secrets[name])
			if err != nil {
				continue
			}
			var sec Secret
			err = tx.QueryRow(ctx, `SELECT salt, value FROM secrets WHERE company_id = $1 AND hash = $2`, companyID, h).Scan(&sec.Salt, &sec.Value)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			sec.Name = name
			out = append(out, sec)
		}
		return nil
	})
	return out, err
}

// declaredSecrets are the secrets the scripts of a computer's view declare (# wmanager-secrets), by the state's names
// of them (regardless of case, as the payload takes them).
func declaredSecrets(ctx context.Context, s *store.Store, companyID string, st *verify.State, view verify.View) (map[string]bool, error) {
	files := st.FilesOf(view)
	var hashes [][]byte
	for p, h := range files {
		if b, err := hex.DecodeString(h); err == nil && library.KindOf(p) != "" {
			hashes = append(hashes, b)
		}
	}
	declared := map[string]bool{} // by the state's name
	byName := func(n string) (string, bool) {
		for k := range st.Secrets {
			if strings.EqualFold(k, n) {
				return k, true
			}
		}
		return "", false
	}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT content FROM files WHERE company_id = $1 AND hash = ANY($2)`, companyID, hashes)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var content []byte
			if err := rows.Scan(&content); err != nil {
				return err
			}
			if !utf8.Valid(content) {
				continue // the payload doesn't read one as text either
			}
			names, err := scriptlines.Secrets(strings.ReplaceAll(strings.TrimPrefix(string(content), "\ufeff"), "\r\n", "\n"))
			if err != nil {
				continue // nor runs one whose comment lines it can't read
			}
			for _, n := range names {
				if k, ok := byName(n); ok {
					declared[k] = true
				}
			}
		}
		return rows.Err()
	})
	return declared, err
}

// The states parsed for ComputerFile, by the hash of what was kept: a few, the newest of each company asking.
var parsed = struct {
	sync.Mutex
	m     map[[32]byte]*verify.State
	order [][32]byte
}{m: map[[32]byte]*verify.State{}}

const keepParsed = 32

func parsedState(raw []byte) (*verify.State, error) {
	k := sha256.Sum256(raw)
	parsed.Lock()
	st, ok := parsed.m[k]
	parsed.Unlock()
	if ok {
		return st, nil
	}
	var signed verify.Signed
	if err := json.Unmarshal(raw, &signed); err != nil {
		return nil, err
	}
	st, err := verify.ParseState(signed.Statement)
	if err != nil {
		return nil, err
	}
	parsed.Lock()
	defer parsed.Unlock()
	if _, ok := parsed.m[k]; !ok {
		parsed.m[k] = st
		parsed.order = append(parsed.order, k)
		if len(parsed.order) > keepParsed {
			delete(parsed.m, parsed.order[0])
			parsed.order = parsed.order[1:]
		}
	}
	return st, nil
}
