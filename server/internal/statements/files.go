package statements

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/store"
)

// The file a run of an action approved in advance leaves (the diagnostics bundle, stage 5b-3): the agent gives it in
// parts while the run runs, then its size and SHA-256, which the server checks against the parts. Only the company's
// administrators download it (decided 2026-11-30), each download in the audit log; it is kept the company's
// period of diagnostics (retention.Diagnostics: 14 days by default, decided 2026-11-30), from when it began.

// Limits of an action's file.
const (
	MaxActionFile     = agentproto.MaxActionFile
	MaxActionFilePart = 4 << 20
)

// ErrActionFile is a part or an end the file doesn't take: the run not running on this computer, a part not the next, the
// file past MaxActionFile, or its size or SHA-256 not its parts'.
var ErrActionFile = errors.New("statements: not what the run's file takes")

// pruneFiles removes the files kept past their time, and those never completed a day after they began.
func pruneFiles(ctx context.Context, tx pgx.Tx, now time.Time) error {
	_, err := tx.Exec(ctx, `DELETE FROM action_files WHERE expires <= $1 OR (NOT complete AND created_at <= $2)`, now, now.Add(-24*time.Hour))
	return err
}

// PutActionFilePart keeps part n of the file the computer's run of an action leaves: the run running, n the next part (0
// begins it anew), the file within MaxActionFile.
func PutActionFilePart(ctx context.Context, s *store.Store, companyID, computerID, id string, n int, data []byte, now time.Time) error {
	if n < 0 || len(data) == 0 || len(data) > MaxActionFilePart {
		return fmt.Errorf("%w: a part of 1 byte to %d", ErrActionFile, MaxActionFilePart)
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := pruneFiles(ctx, tx, now); err != nil {
			return err
		}
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM action_runs WHERE company_id = $1 AND id = $2 AND computer_id = $3 FOR UPDATE`,
			companyID, id, computerID).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && status != "running") {
			return fmt.Errorf("%w: the run isn't running on this computer", ErrActionFile)
		}
		if err != nil {
			return err
		}
		if n == 0 {
			days, err := retention.Days(ctx, tx, companyID, retention.Diagnostics)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM action_files WHERE company_id = $1 AND id = $2 AND computer_id = $3`, companyID, id, computerID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO action_files (company_id, id, computer_id, created_at, expires) VALUES ($1, $2, $3, $4, $5)`,
				companyID, id, computerID, now, now.Add(time.Duration(days)*retention.Day)); err != nil {
				return err
			}
		}
		var parts int
		var size int64
		var complete bool
		err = tx.QueryRow(ctx, `SELECT parts, size, complete FROM action_files WHERE company_id = $1 AND id = $2 AND computer_id = $3`,
			companyID, id, computerID).Scan(&parts, &size, &complete)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (complete || parts != n)) {
			return fmt.Errorf("%w: not the next part", ErrActionFile)
		}
		if err != nil {
			return err
		}
		if size+int64(len(data)) > MaxActionFile {
			return fmt.Errorf("%w: a file of more than %d MB", ErrActionFile, MaxActionFile>>20)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO action_file_parts (company_id, id, computer_id, n, data) VALUES ($1, $2, $3, $4, $5)`,
			companyID, id, computerID, n, data); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE action_files SET parts = parts + 1, size = size + $4 WHERE company_id = $1 AND id = $2 AND computer_id = $3`,
			companyID, id, computerID, len(data))
		return err
	})
}

// EndActionFile completes the file the computer's run left when its size and SHA-256 are its parts'; one that isn't is
// removed.
func EndActionFile(ctx context.Context, s *store.Store, companyID, computerID, id string, size int64, sum string) error {
	bad := false
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM action_runs WHERE company_id = $1 AND id = $2 AND computer_id = $3`,
			companyID, id, computerID).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && status != "running") {
			return fmt.Errorf("%w: the run isn't running on this computer", ErrActionFile)
		}
		if err != nil {
			return err
		}
		var have int64
		var complete bool
		err = tx.QueryRow(ctx, `SELECT size, complete FROM action_files WHERE company_id = $1 AND id = $2 AND computer_id = $3 FOR UPDATE`,
			companyID, id, computerID).Scan(&have, &complete)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && complete) {
			return fmt.Errorf("%w: no file begun", ErrActionFile)
		}
		if err != nil {
			return err
		}
		h := sha256.New()
		if err := copyParts(ctx, tx, companyID, id, computerID, h); err != nil {
			return err
		}
		if have != size || hex.EncodeToString(h.Sum(nil)) != sum {
			bad = true
			_, err := tx.Exec(ctx, `DELETE FROM action_files WHERE company_id = $1 AND id = $2 AND computer_id = $3`, companyID, id, computerID)
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE action_files SET complete = true, sha256 = $4 WHERE company_id = $1 AND id = $2 AND computer_id = $3`,
			companyID, id, computerID, sum)
		return err
	})
	if err == nil && bad {
		return fmt.Errorf("%w: its size or SHA-256 isn't its parts'", ErrActionFile)
	}
	return err
}

// copyParts writes the file's parts, in their order.
func copyParts(ctx context.Context, tx pgx.Tx, companyID, id, computerID string, w io.Writer) error {
	var parts int
	if err := tx.QueryRow(ctx, `SELECT parts FROM action_files WHERE company_id = $1 AND id = $2 AND computer_id = $3`,
		companyID, id, computerID).Scan(&parts); err != nil {
		return err
	}
	for n := range parts { // one part at a time: never the whole file in memory
		var data []byte
		if err := tx.QueryRow(ctx, `SELECT data FROM action_file_parts WHERE company_id = $1 AND id = $2 AND computer_id = $3 AND n = $4`,
			companyID, id, computerID, n).Scan(&data); err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	return nil
}

// ActionFileInfo is a run's file as the panel shows it.
type ActionFileInfo struct {
	Size    int64
	Expires time.Time
}

// ActionFilesOf are the company's complete files, by run id and computer, for one of its administrators (none for another
// member: RLS).
func ActionFilesOf(ctx context.Context, s *store.Store, accountID, companyID string, now time.Time) (map[[2]string]ActionFileInfo, error) {
	out := map[[2]string]ActionFileInfo{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, computer_id, size, expires FROM action_files
		                            WHERE company_id = $1 AND complete AND expires > $2`, companyID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, c string
			var f ActionFileInfo
			if err := rows.Scan(&id, &c, &f.Size, &f.Expires); err != nil {
				return err
			}
			out[[2]string{id, c}] = f
		}
		return rows.Err()
	})
	return out, err
}

// ErrNoActionFile is a file that isn't there (none, not complete, past its time).
var ErrNoActionFile = errors.New("statements: no such file")

// WriteActionFile writes a run's complete file, for one of the company's administrators, the download in the audit log:
// first calls begin with its size (to set the response's headers) before anything is written. Each part is read in a
// transaction of its own: a slow download holds none open.
func WriteActionFile(ctx context.Context, s *store.Store, accountID, companyID, id, computerID string, now time.Time,
	begin func(size int64), w io.Writer) error {
	var parts int
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var size int64
		var action string
		err := tx.QueryRow(ctx, `SELECT f.size, f.parts, r.action FROM action_files f JOIN action_runs r USING (company_id, id, computer_id)
		                         WHERE f.company_id = $1 AND f.id = $2 AND f.computer_id = $3 AND f.complete AND f.expires > $4`,
			companyID, id, computerID, now).Scan(&size, &parts, &action)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoActionFile
		}
		if err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "action.file_downloaded",
			map[string]any{"action": action, "id": id, "computer": computerID, "size": size}); err != nil {
			return err
		}
		begin(size)
		return nil
	})
	if err != nil {
		return err
	}
	for n := range parts {
		var data []byte
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT data FROM action_file_parts WHERE company_id = $1 AND id = $2 AND computer_id = $3 AND n = $4`,
				companyID, id, computerID, n).Scan(&data)
		}); err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	return nil
}
