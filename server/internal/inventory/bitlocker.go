package inventory

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/store"
)

// BitLocker's recovery keys (v1.2, requirement 27; decided 2026-12-05, docs/v1.2.md): the server keeps the recovery
// password of each of a computer's fixed drives, as its agent gives them (all of them each time, in place of those
// it had), which it can read as it can the secrets. The company's members see which keys the server holds and since
// when; only its administrators see a key, each showing in the audit log. The inventory's protectors are the
// computer's word of which keys it has; the server's own record is what it holds.

// maxReadAhead is how far a computer's time of a read may run ahead of the server's and still order its sets (its
// signed requests' own window).
const maxReadAhead = 5 * time.Minute

// ErrBitLockerKeys is a set of keys the server won't take: none of it is kept.
var ErrBitLockerKeys = errors.New("not the computer's BitLocker recovery keys")

// ErrWiped is a computer marked lost with a wipe (v1.2, requirement 30), or being reset (v1.3, requirement 31): the
// server keeps none of its recovery keys.
var ErrWiped = errors.New("inventory: the computer is marked to be wiped or reset: the server keeps none of its recovery keys")

// ErrNoBitLockerKey is a key the server doesn't hold.
var ErrNoBitLockerKey = errors.New("inventory: no such recovery key")

// BitLockerKey is a recovery key as the panel lists it, without the password.
type BitLockerKey struct {
	Computer  string
	Drive     string
	Protector string
	GivenAt   time.Time
	ShownAt   time.Time // when last shown (zero: never), which has it changed (27b)
}

// TakeBitLockerKeys keeps a computer's recovery passwords, each checked for its form, in place of those it gave
// before: all of them, or none. A key it gave before keeps when it came; the keys of a drive it couldn't read
// (unread: a locked one) are kept as they were. readAt is when the computer read them, by its own clock: a set read
// before the one taken last (the service's and a job's sends crossing) changes nothing, so an older read never takes
// a newer key off. It answers the keys' ids the server now holds of the computer, sorted.
func TakeBitLockerKeys(ctx context.Context, s *store.Store, c computers.Computer, keys []agentproto.BitLockerKey, unread []string,
	readAt, now time.Time) ([]string, error) {
	if readAt.IsZero() {
		return nil, fmt.Errorf("%w: no time of the read", ErrBitLockerKeys)
	}
	if len(keys) > agentproto.MaxBitLockerKeys || len(unread) > agentproto.MaxBitLockerKeys {
		return nil, fmt.Errorf("%w: more than %d", ErrBitLockerKeys, agentproto.MaxBitLockerKeys)
	}
	for i, d := range unread {
		if !agentproto.ValidDrive(d) {
			return nil, fmt.Errorf("%w: unread drive #%d is not a drive's letter", ErrBitLockerKeys, i+1)
		}
	}
	if unread == nil {
		unread = []string{}
	}
	// An error names a key by its place, never by a value: a wrong field could hold a password
	ids := make([]string, 0, len(keys))
	for i, k := range keys {
		switch {
		case !agentproto.ValidDrive(k.Drive):
			return nil, fmt.Errorf("%w: key #%d: not a drive's letter", ErrBitLockerKeys, i+1)
		case !agentproto.ValidProtector(k.Protector):
			return nil, fmt.Errorf("%w: key #%d: not a key protector's id", ErrBitLockerKeys, i+1)
		case slices.Contains(ids, k.Protector):
			return nil, fmt.Errorf("%w: the key %s twice", ErrBitLockerKeys, k.Protector)
		case !agentproto.ValidRecoveryPassword(k.Password):
			return nil, fmt.Errorf("%w: the key %s is not a recovery password", ErrBitLockerKeys, k.Protector)
		}
		ids = append(ids, k.Protector)
	}
	keys = slices.SortedFunc(slices.Values(keys), func(a, b agentproto.BitLockerKey) int { // one order: no deadlock
		return strings.Compare(a.Protector, b.Protector)
	})
	var held []string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// The computer's row locked: one set of its at a time, the newest read kept; and none of a computer marked to be
		// wiped, whose keys the server deleted (a mark signed meanwhile waits for this lock: statements.SubmitMark)
		var last *time.Time
		var lost string
		var reset bool
		if err := tx.QueryRow(ctx, `SELECT bitlocker_read_at, coalesce(lost, ''), reset_at IS NOT NULL FROM computers WHERE id = $1 FOR NO KEY UPDATE`, c.ID).
			Scan(&last, &lost, &reset); err != nil {
			return err
		}
		if lost == "wipe" || reset {
			return ErrWiped
		}
		// A time kept from a clock far ahead (since put right) holds no later set off; the computer's own times are
		// compared otherwise, whenever its sends arrive
		stale := last != nil && readAt.Before(*last) && !last.After(now.Add(maxReadAhead))
		if !stale {
			if _, err := tx.Exec(ctx, `UPDATE computers SET bitlocker_read_at = $2 WHERE id = $1`, c.ID, readAt); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM bitlocker_keys WHERE computer_id = $1 AND NOT protector = ANY($2) AND NOT drive = ANY($3)`,
				c.ID, ids, unread); err != nil {
				return err
			}
		}
		for _, k := range keys {
			if stale {
				break
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO bitlocker_keys (computer_id, company_id, protector, drive, given_at) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (computer_id, protector) DO UPDATE SET company_id = excluded.company_id, drive = excluded.drive`,
				c.ID, c.Company, k.Protector, k.Drive, now); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO bitlocker_passwords (computer_id, protector, password) VALUES ($1, $2, $3)
				ON CONFLICT (computer_id, protector) DO UPDATE SET password = excluded.password`,
				c.ID, k.Protector, k.Password); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT protector FROM bitlocker_keys WHERE computer_id = $1 ORDER BY protector`, c.ID)
		if err != nil {
			return err
		}
		held, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return nil, err
	}
	return held, nil
}

// HeldBitLockerKeys are the ids of the recovery keys the server holds of a computer, sorted: the poll tells the
// computer, which gives them again when one it has is missing (after a backup was restored). Nil for a computer
// marked to be wiped (v1.2, requirement 30) or being reset (v1.3, requirement 31): its keys aren't asked for.
func HeldBitLockerKeys(ctx context.Context, s *store.Store, computerID string) ([]string, error) {
	ids := []string{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// None asked for from a computer marked to be wiped (nil: not said), which would otherwise send them at each
		// round, refused (ErrWiped)
		var lost string
		var reset bool
		if err := tx.QueryRow(ctx, `SELECT coalesce(lost, ''), reset_at IS NOT NULL FROM computers WHERE id = $1`, computerID).
			Scan(&lost, &reset); err == nil && (lost == "wipe" || reset) {
			ids = nil
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT protector FROM bitlocker_keys WHERE computer_id = $1 ORDER BY protector`, computerID)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return ids, err
}

// BitLockerKeysOf are the recovery keys the server holds of the company's computers (one computer when computerID
// is set), without their passwords, for one of its members: by computer, drive and id.
func BitLockerKeysOf(ctx context.Context, s *store.Store, accountID, companyID, computerID string) ([]BitLockerKey, error) {
	out := []BitLockerKey{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT computer_id, drive, protector, given_at, shown_at FROM bitlocker_keys
			WHERE company_id = $1 AND ($2 = '' OR computer_id = $2) ORDER BY computer_id, drive, protector`, companyID, computerID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (BitLockerKey, error) {
			var k BitLockerKey
			var shown *time.Time
			err := r.Scan(&k.Computer, &k.Drive, &k.Protector, &k.GivenAt, &shown)
			if shown != nil {
				k.ShownAt = *shown
			}
			return k, err
		})
		return err
	})
	return out, err
}

// ShowBitLockerKey gives one of the company's administrators a recovery password the server holds, the showing
// written to the company's audit log in the same transaction, before the password goes out, and kept on the key
// (shown_at: it is to be changed, 27b).
func ShowBitLockerKey(ctx context.Context, s *store.Store, accountID, companyID, computerID, protector string, now time.Time) (BitLockerKey, string, error) {
	k := BitLockerKey{Computer: computerID, Protector: protector}
	var password string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		switch role, err := chains.Role(ctx, tx, accountID, companyID); {
		case err != nil:
			return err
		case role == "":
			return chains.ErrNotMember
		case role != "admin":
			return chains.ErrNotAdmin
		}
		err := tx.QueryRow(ctx, `
			SELECT k.drive, k.given_at, p.password FROM bitlocker_keys k JOIN bitlocker_passwords p USING (computer_id, protector)
			WHERE k.company_id = $1 AND k.computer_id = $2 AND k.protector = $3`, companyID, computerID, protector).
			Scan(&k.Drive, &k.GivenAt, &password)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoBitLockerKey
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE bitlocker_keys SET shown_at = $3 WHERE computer_id = $1 AND protector = $2`,
			computerID, protector, now); err != nil {
			return err
		}
		k.ShownAt = now
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "bitlocker.key_shown",
			map[string]any{"computer": computerID, "drive": k.Drive, "protector": protector})
		return err
	})
	if err != nil {
		return BitLockerKey{}, "", err
	}
	return k, password, nil
}

// NamedKey is a recovery password a computer's inventory names: its drive and its protector's id (the computer's
// word, which the server's own record of the keys it holds is compared with).
type NamedKey struct {
	Drive     string
	Protector string
}

// RecoveryPasswordsOf are the recovery passwords an inventory names (bitlocker, by drive, its protectors of the kind
// "recovery password"), by drive and id; with each drive with protection on that names none.
func RecoveryPasswordsOf(inv map[string]any) (named []NamedKey, without []string) {
	drives, _ := inv["bitlocker"].(map[string]any)
	for _, d := range slices.Sorted(maps.Keys(drives)) {
		drive, _ := drives[d].(map[string]any)
		protectors, _ := drive["protectors"].(map[string]any)
		n := 0
		for _, id := range slices.Sorted(maps.Keys(protectors)) {
			if protectors[id] == "recovery password" {
				named = append(named, NamedKey{Drive: d, Protector: agentproto.NormalProtector(id)})
				n++
			}
		}
		if n == 0 && drive["protection"] == "on" {
			without = append(without, d)
		}
	}
	return named, without
}

// KeyMissing says whether a computer's inventory (its bitlocker section, by drive) names a recovery key the server
// doesn't hold (held, the ids), or has a drive with protection on that names none.
func KeyMissing(bitlocker map[string]any, held []string) bool {
	named, without := RecoveryPasswordsOf(map[string]any{"bitlocker": bitlocker})
	if len(without) > 0 {
		return true
	}
	for _, k := range named {
		if !slices.Contains(held, k.Protector) {
			return true
		}
	}
	return false
}
