package inventory

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"slices"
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
// export in the company's audit log), in the same transaction, before the passwords go out. By computer name. The keys
// are locked in their primary key's order, as TakeBitLockerKeys upserts them; a key deleted at that very moment (a
// rotation, a lost computer's, a reset) is locked in another order, and PostgreSQL ends one side of such a deadlock:
// the export is asked again, the agent sends its keys again. Also, run in the same transaction after the keys, exports
// what goes out with them (the BIOS passwords, records.ExportBIOSPasswordsTx: v1.4, part 33c-3), all or nothing.
func ExportBitLockerKeys(ctx context.Context, s *store.Store, accountID, companyID string, now time.Time,
	also ...func(pgx.Tx) error) ([]ExportedKey, error) {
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
			WHERE k.company_id = $1 ORDER BY k.computer_id, k.protector FOR NO KEY UPDATE OF k`, companyID)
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
		computers, protectors := make([]string, len(out)), make([]string, len(out))
		for i, k := range out {
			computers[i], protectors[i] = k.Computer, k.Protector
		}
		if _, err := tx.Exec(ctx, `UPDATE bitlocker_keys SET shown_at = $3
		                           WHERE (computer_id, protector) IN (SELECT * FROM unnest($1::text[], $2::text[]))`,
			computers, protectors, now); err != nil {
			return err
		}
		slices.SortFunc(out, func(a, b ExportedKey) int {
			return cmp.Or(cmp.Compare(a.ComputerName, b.ComputerName), cmp.Compare(a.Computer, b.Computer),
				cmp.Compare(a.Drive, b.Drive), cmp.Compare(a.Protector, b.Protector))
		})
		for _, k := range out {
			if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "bitlocker.key_shown",
				map[string]any{"computer": k.Computer, "drive": k.Drive, "protector": k.Protector, "export": true}); err != nil {
				return err
			}
		}
		for _, f := range also {
			if err := f(tx); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// ExportedComputer is a computer as the company's export has it: when it enrolled and last called, and its newest
// inventory as it gave it (nil fields: none yet).
type ExportedComputer struct {
	Computer, Name         string
	EnrolledAt             time.Time
	LastContact            *time.Time
	FirstAt, ReportedAt    *time.Time
	Inventory, Now, Errors jsontext.Value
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
			c.Inventory, c.Now, c.Errors = inv, now, errs
			return c, err
		})
		return err
	})
	return out, err
}

// ExportedChange is one of a computer's inventory changes the server keeps.
type ExportedChange struct {
	ID       int64
	Computer string
	At       time.Time
	Path     []string
	Kind     string
	Old, New jsontext.Value
}

// ExportChanges is a page of a computer's inventory changes for one of its company's members, in the order they were
// kept, after the one given (0 first), at most n (by the computer: its index).
func ExportChanges(ctx context.Context, s *store.Store, accountID, companyID, computer string, after int64, n int) ([]ExportedChange, error) {
	var out []ExportedChange
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, computer_id, at, path, kind, old, new FROM inventory_changes
		                            WHERE company_id = $1 AND computer_id = $2 AND id > $3 ORDER BY id LIMIT $4`,
			companyID, computer, after, n)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ExportedChange, error) {
			var c ExportedChange
			var old, nw []byte
			err := r.Scan(&c.ID, &c.Computer, &c.At, &c.Path, &c.Kind, &old, &nw)
			c.Old, c.New = old, nw
			return c, err
		})
		return err
	})
	return out, err
}
