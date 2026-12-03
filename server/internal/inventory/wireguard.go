package inventory

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/store"
)

// The WireGuard keys (v1.1, requirement 40; decided 2026-12-03): the public key of each of a computer's tunnels, as
// the computer gives it, signed with its own key, with the time it signed it (again at least once in 20 hours). The
// inventory has them too, but only as the computer's (or a hacked server's) word: one added on the company's VPN
// server lets whoever has its private key in as that computer. The server checks them, keeps them and passes them on
// to the company's administrators; wmanager-sign checks them again against the computer's key, whose id the
// administrator's signed state names, and prints them for the VPN server when they were signed within 7 days.

// ErrWireGuardKeys is a set of keys the server won't take: none of it is kept.
var ErrWireGuardKeys = errors.New("not the computer's signed WireGuard keys")

// TakeWireGuardKeys keeps the computer's tunnels' keys, each checked (its form, its time, the computer's signature),
// in place of those it gave before: all of them, or none. A key the computer gave before keeps when it was first
// given, its newest signature kept.
func TakeWireGuardKeys(ctx context.Context, s *store.Store, c computers.Computer, keys []agentproto.WireGuardKey, now time.Time) error {
	if len(keys) > agentproto.MaxWireGuardKeys {
		return fmt.Errorf("%w: more than %d", ErrWireGuardKeys, agentproto.MaxWireGuardKeys)
	}
	seen := map[string]bool{}
	signedAt := make([]time.Time, len(keys))
	for i, k := range keys {
		at, timeOK := agentproto.ParseWireGuardTime(k.SignedAt)
		d := agentproto.WireGuardDigest(c.ID, k.Tunnel, k.Key, k.SignedAt)
		switch {
		case !agentproto.ValidTunnel(k.Tunnel):
			return fmt.Errorf("%w: %.40q is not a tunnel's name", ErrWireGuardKeys, k.Tunnel)
		case seen[strings.ToLower(k.Tunnel)]: // a file's name on Windows: regardless of case
			return fmt.Errorf("%w: the tunnel %s twice", ErrWireGuardKeys, k.Tunnel)
		case !agentproto.ValidWireGuardKey(k.Key):
			return fmt.Errorf("%w: the tunnel %s's key is not a WireGuard key", ErrWireGuardKeys, k.Tunnel)
		case !timeOK:
			return fmt.Errorf("%w: the tunnel %s's key has no signing time", ErrWireGuardKeys, k.Tunnel)
		case at.Sub(now) > agentproto.WireGuardAhead:
			return fmt.Errorf("%w: the tunnel %s's key is signed later than now (%s): the computer's clock is off",
				ErrWireGuardKeys, k.Tunnel, k.SignedAt)
		case !ecdsa.VerifyASN1(c.Key, d[:], k.Signature):
			return fmt.Errorf("%w: the tunnel %s's key is not signed by this computer", ErrWireGuardKeys, k.Tunnel)
		}
		seen[strings.ToLower(k.Tunnel)] = true
		signedAt[i] = at
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		tunnels := make([]string, 0, len(keys))
		for _, k := range keys {
			tunnels = append(tunnels, k.Tunnel)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM wireguard_keys WHERE computer_id = $1 AND NOT tunnel = ANY($2)`, c.ID, tunnels); err != nil {
			return err
		}
		for i, k := range keys {
			if _, err := tx.Exec(ctx, `
				INSERT INTO wireguard_keys (computer_id, company_id, tunnel, public_key, signed_at, signature, given_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7)
				ON CONFLICT (computer_id, tunnel) DO UPDATE
				SET company_id = excluded.company_id, public_key = excluded.public_key, signed_at = excluded.signed_at,
				    signature = excluded.signature,
				    given_at = CASE WHEN wireguard_keys.public_key = excluded.public_key THEN wireguard_keys.given_at
				                    ELSE excluded.given_at END`,
				c.ID, c.Company, k.Tunnel, k.Key, signedAt[i], k.Signature, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// SignedWireGuardKey is a computer's tunnel's key as the server keeps it, with the computer's public key (SPKI, DER)
// that its signature checks with. All of it is the server's word: wmanager-sign checks the computer's key against
// the id its signed state names.
type SignedWireGuardKey struct {
	Computer    string    `json:"computer"`
	ComputerKey []byte    `json:"computer_key"`
	Tunnel      string    `json:"tunnel"`
	Key         string    `json:"key"`
	SignedAt    string    `json:"signed_at"` // as the computer signed it (agentproto.WireGuardTimeFormat)
	Signature   []byte    `json:"signature"`
	GivenAt     time.Time `json:"given_at"`
}

// SignedWireGuardKeys are the keys the company's computers gave, by computer and tunnel, for one of its
// administrators (who adds them on the VPN server).
func SignedWireGuardKeys(ctx context.Context, s *store.Store, accountID, companyID string) ([]SignedWireGuardKey, error) {
	out := []SignedWireGuardKey{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		switch role, err := chains.Role(ctx, tx, accountID, companyID); {
		case err != nil:
			return err
		case role == "":
			return chains.ErrNotMember
		case role != "admin":
			return chains.ErrNotAdmin
		}
		rows, err := tx.Query(ctx, `
			SELECT w.computer_id, c.public_key, w.tunnel, w.public_key, w.signed_at, w.signature, w.given_at
			FROM wireguard_keys w JOIN computers c ON c.id = w.computer_id AND c.company_id = w.company_id
			WHERE w.company_id = $1 ORDER BY w.computer_id, w.tunnel`, companyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k SignedWireGuardKey
			var at time.Time
			if err := rows.Scan(&k.Computer, &k.ComputerKey, &k.Tunnel, &k.Key, &at, &k.Signature, &k.GivenAt); err != nil {
				return err
			}
			k.SignedAt = at.UTC().Format(agentproto.WireGuardTimeFormat)
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}
