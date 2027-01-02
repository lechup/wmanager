package computers

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/seal"
	"github.com/lechup/wmanager/server/internal/store"
)

// The sealing keys (v1.5, part 45a-3; docs/agent.md, "The sealing keys"): each computer gives its sealing key's
// public part, signed with its own key, at least once in agentproto.SealKeyResign; the server checks it as whoever
// seals will (seal.CheckKey), keeps the one given last and passes it on to the company's computers that ask. It can't pass
// off a key of its own: each computer checks the signature against the id its verified state names.

// ErrSealKey is a sealing key the server won't take: not kept.
var ErrSealKey = errors.New("not the computer's signed sealing key")

// ErrSealKeysAsked is a list of computers whose sealing keys the server won't look up.
var ErrSealKeysAsked = errors.New("not a list of computers' ids")

var computerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TakeSealKey keeps the computer's sealing key, checked (its form, its time, the computer's signature, its id), in
// place of the one it gave before.
func TakeSealKey(ctx context.Context, s *store.Store, c Computer, k agentproto.SealKey, now time.Time) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var spki []byte
		if err := tx.QueryRow(ctx, `SELECT public_key FROM computers WHERE id = $1 AND company_id = $2`, c.ID, c.Company).
			Scan(&spki); err != nil {
			return err
		}
		if _, err := seal.CheckKey(c.ID, spki, k, now); err != nil {
			return fmt.Errorf("%w: %v", ErrSealKey, err)
		}
		at, _ := agentproto.ParseWireGuardTime(k.SignedAt)
		_, err := tx.Exec(ctx, `
			INSERT INTO seal_keys (computer_id, company_id, public_key, signed_at, signature) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (computer_id) DO UPDATE
			SET company_id = excluded.company_id, public_key = excluded.public_key, signed_at = excluded.signed_at,
			    signature = excluded.signature`,
			c.ID, c.Company, k.Key, at, k.Signature)
		return err
	})
}

// SealKeys are the sealing keys the company's computers of those ids gave, each with the computer's public key, for
// one of its computers about to seal to them; a computer of another company, one marked lost (v1.2, requirement 30),
// one that gave none or none signed within agentproto.SealKeyMaxAge (offline that long: whoever seals takes no such
// key) isn't among them.
func SealKeys(ctx context.Context, s *store.Store, companyID string, ids []string, now time.Time) ([]agentproto.SignedSealKey, error) {
	if len(ids) == 0 || len(ids) > agentproto.MaxSealKeys {
		return nil, fmt.Errorf("%w: %d of them", ErrSealKeysAsked, len(ids))
	}
	for _, id := range ids {
		if !computerID.MatchString(id) {
			return nil, fmt.Errorf("%w: %.70q", ErrSealKeysAsked, id)
		}
	}
	out := []agentproto.SignedSealKey{}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT k.computer_id, c.public_key, k.public_key, k.signed_at, k.signature
			FROM seal_keys k JOIN computers c ON c.id = k.computer_id AND c.company_id = k.company_id
			WHERE k.company_id = $1 AND k.computer_id = ANY($2) AND c.lost IS NULL AND k.signed_at >= $3
			ORDER BY k.computer_id`, companyID, ids, now.Add(-agentproto.SealKeyMaxAge))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k agentproto.SignedSealKey
			var at time.Time
			if err := rows.Scan(&k.Computer, &k.ComputerKey, &k.Key, &at, &k.Signature); err != nil {
				return err
			}
			k.SignedAt = at.UTC().Format(agentproto.WireGuardTimeFormat)
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}
