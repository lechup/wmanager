package computers

import (
	"context"
	"encoding/json/v2"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/store"
)

// The BIOS update's state (v1.4, part 33d-3c-2; docs/v1.4.md "Drivers and BIOS"): the computer's agent gives it at
// each change (POST bios-update), the server keeps the last one with the computer, and its page shows it, why there
// was no BIOS update: the state in the panel's language, the agent's outcome in English as its log has it.

// ErrBIOSUpdate is a BIOS update's state not as an agent gives it.
var ErrBIOSUpdate = errors.New("computers: not a BIOS update's state as an agent gives it")

// SetBIOSUpdate keeps the BIOS update's state the computer's agent gave, in place of the one before.
func SetBIOSUpdate(ctx context.Context, s *store.Store, c Computer, st agentproto.BIOSUpdateState, now time.Time) error {
	if !st.Valid() {
		return ErrBIOSUpdate
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE computers SET bios_update = $2::jsonb, bios_update_at = $3 WHERE id = $1`, c.ID, string(raw), now)
		return err
	})
}

// BIOSUpdate is a computer's BIOS update's state as its agent gave it last: At, when the server took it; OutcomeTime,
// the outcome's time by the computer's clock (zero: none).
type BIOSUpdate struct {
	agentproto.BIOSUpdateState
	At          time.Time
	OutcomeTime time.Time
}

// BIOSUpdateOf is the BIOS update's state the computer's agent gave last (nil: none, an agent before v1.4's part
// 33d-3c-2, or one not as an agent gives it), for one of the company's members.
func BIOSUpdateOf(ctx context.Context, s *store.Store, accountID, companyID, computerID string) (*BIOSUpdate, error) {
	var out *BIOSUpdate
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		var raw []byte
		var at *time.Time
		err := tx.QueryRow(ctx, `SELECT bios_update, bios_update_at FROM computers WHERE id = $1 AND company_id = $2`,
			computerID, companyID).Scan(&raw, &at)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (raw == nil || at == nil) {
			return nil
		}
		if err != nil {
			return err
		}
		var st agentproto.BIOSUpdateState
		if json.Unmarshal(raw, &st) != nil || !st.Valid() {
			return nil
		}
		out = &BIOSUpdate{BIOSUpdateState: st, At: *at}
		if st.OutcomeAt != "" {
			out.OutcomeTime, _ = time.Parse(time.RFC3339, st.OutcomeAt)
		}
		return nil
	})
	return out, err
}
