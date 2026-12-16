package inventory

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/store"
)

// A company's export, while its removal is announced (v1.3, requirement 26c; docs/server.md "Removing a company").

// ExportedKey is a recovery password exported, with its computer's name.
type ExportedKey struct {
	BitLockerKey
	ComputerName, Password string
}

// ExportBitLockerKeys gives one of the company's administrators every recovery password the server holds of its
// computers, once its removal is announced: each counts as shown (shown_at, and an entry bitlocker.key_shown with
// export in the company's audit log), in the same transaction, before the passwords go out. By computer name.
func ExportBitLockerKeys(ctx context.Context, s *store.Store, accountID, companyID string, now time.Time) ([]ExportedKey, error) {
	var out []ExportedKey
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		switch role, err := chains.Role(ctx, tx, accountID, companyID); {
		case err != nil:
			return err
		case role == "":
			return chains.ErrNotMember
		case role != "admin":
			return chains.ErrNotAdmin
		}
		if err := accounts.Announced(ctx, tx, companyID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT k.computer_id, c.name, k.drive, k.protector, k.given_at, p.password
			FROM bitlocker_keys k JOIN bitlocker_passwords p USING (computer_id, protector) JOIN computers c ON c.id = k.computer_id
			WHERE k.company_id = $1 ORDER BY c.name, k.computer_id, k.drive, k.protector FOR UPDATE OF k`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ExportedKey, error) {
			var k ExportedKey
			err := r.Scan(&k.Computer, &k.ComputerName, &k.Drive, &k.Protector, &k.GivenAt, &k.Password)
			k.ShownAt = now
			return k, err
		})
		if err != nil {
			return err
		}
		for _, k := range out {
			if _, err := tx.Exec(ctx, `UPDATE bitlocker_keys SET shown_at = $3 WHERE computer_id = $1 AND protector = $2`,
				k.Computer, k.Protector, now); err != nil {
				return err
			}
			if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "bitlocker.key_shown",
				map[string]any{"computer": k.Computer, "drive": k.Drive, "protector": k.Protector, "export": true}); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// ExportedComputer is a computer as the company's export has it: when it enrolled and last called, its newest
// inventory as it gave it (nil fields: none yet), and the changes the server keeps of it, oldest first.
type ExportedComputer struct {
	Computer, Name         string
	EnrolledAt             time.Time
	LastContact            *time.Time
	FirstAt, ReportedAt    *time.Time
	Inventory, Now, Errors jsontext.Value
	Changes                []ExportedChange
}

// ExportedChange is one of a computer's inventory changes.
type ExportedChange struct {
	At       time.Time
	Path     []string
	Kind     string
	Old, New jsontext.Value
}

// ExportComputers is a page of the company's computers for one of its members, by id after the one given (""
// first), at most n.
func ExportComputers(ctx context.Context, s *store.Store, accountID, companyID, after string, n int) ([]ExportedComputer, error) {
	var out []ExportedComputer
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT c.id, c.name, c.enrolled_at, c.last_contact, i.first_at, i.reported_at, i.inventory, i.now, i.errors
			FROM computers c LEFT JOIN inventories i ON i.computer_id = c.id
			WHERE c.company_id = $1 AND c.id > $2 ORDER BY c.id LIMIT $3`, companyID, after, n)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ExportedComputer, error) {
			var c ExportedComputer
			var inv, now, errs []byte
			err := r.Scan(&c.Computer, &c.Name, &c.EnrolledAt, &c.LastContact, &c.FirstAt, &c.ReportedAt, &inv, &now, &errs)
			c.Inventory, c.Now, c.Errors = bytes.Clone(inv), bytes.Clone(now), bytes.Clone(errs)
			return c, err
		})
		if err != nil || len(out) == 0 {
			return err
		}
		ids := make([]string, len(out))
		at := map[string]int{}
		for i, c := range out {
			ids[i], at[c.Computer] = c.Computer, i
		}
		rows, err = tx.Query(ctx, `SELECT computer_id, at, path, kind, old, new FROM inventory_changes
		                           WHERE company_id = $1 AND computer_id = ANY($2) ORDER BY computer_id, at, id`, companyID, ids)
		if err != nil {
			return err
		}
		var id string
		var ch ExportedChange
		var old, nw []byte
		_, err = pgx.ForEachRow(rows, []any{&id, &ch.At, &ch.Path, &ch.Kind, &old, &nw}, func() error {
			ch.Old, ch.New = bytes.Clone(old), bytes.Clone(nw)
			out[at[id]].Changes = append(out[at[id]].Changes, ch)
			ch = ExportedChange{}
			return nil
		})
		return err
	})
	return out, err
}
