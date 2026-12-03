package inventory

import (
	"context"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/store"
)

// Packages are the Chocolatey packages the company's computers have, for a member (v1.1, requirement 32: the
// versions of the packages per group): by computer id, its packages by id in lower case, their versions, as its
// newest report gives them. A computer whose report doesn't give them (none yet, a payload of v1.0's, Chocolatey
// not read) isn't in the map.
func Packages(ctx context.Context, s *store.Store, accountID, companyID string) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if role, err := chains.Role(ctx, tx, accountID, companyID); err != nil {
			return err
		} else if role == "" {
			return ErrNotMember
		}
		rows, err := tx.Query(ctx, `
			SELECT i.computer_id, i.inventory->'packages' FROM inventories i
			WHERE i.company_id = $1 AND jsonb_typeof(i.inventory->'packages') = 'object'`, companyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var raw []byte
			if err := rows.Scan(&id, &raw); err != nil {
				return err
			}
			got := map[string]string{}
			for name, v := range object(raw) { // a report is a computer's own words: a version that isn't text is left
				switch v := v.(type) {
				case string:
					got[strings.ToLower(name)] = v
				case float64:
					got[strings.ToLower(name)] = strconv.FormatFloat(v, 'f', -1, 64)
				}
			}
			out[id] = got
		}
		return rows.Err()
	})
	return out, err
}

// WireGuardKeys are the public keys of the company's computers' WireGuard tunnels, for a member (v1.1, requirement 40:
// the library's vpn-wireguard, each computer its own key): by computer id, by the tunnel's name.
func WireGuardKeys(ctx context.Context, s *store.Store, accountID, companyID string) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if role, err := chains.Role(ctx, tx, accountID, companyID); err != nil {
			return err
		} else if role == "" {
			return ErrNotMember
		}
		rows, err := tx.Query(ctx, `
			SELECT i.computer_id, i.inventory->'wireguard' FROM inventories i
			WHERE i.company_id = $1 AND jsonb_typeof(i.inventory->'wireguard') = 'object'`, companyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var raw []byte
			if err := rows.Scan(&id, &raw); err != nil {
				return err
			}
			keys := map[string]string{}
			for name, v := range object(raw) {
				if k, ok := v.(string); ok {
					keys[name] = k
				}
			}
			out[id] = keys
		}
		return rows.Err()
	})
	return out, err
}
