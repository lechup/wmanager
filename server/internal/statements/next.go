package statements

import (
	"context"
	"encoding/json/v2"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// The next state as the panel edits it (stage 4a, docs/state.md): one draft per company, made from the newest state
// the server has (or, for a company without one, from today's example settings and the agent the server has),
// saved with a revision, and sent to wmanager-sign as a waiting draft, which is what is signed.

// Errors of the next state.
var (
	ErrChanged   = errors.New("statements: the next state was changed meanwhile")
	ErrNoRelease = errors.New("statements: the next state names no release certificate or no wmanager version")
)

// Defaults are what a company's first draft names besides today's example settings: the SHA-256 of the release
// certificate and wmanager's version, those of the agent the server has (WMANAGER_AGENT_DIR), until their editor
// comes (4a-4). Either may be empty, when the server has no agent.
type Defaults struct {
	Release string
	Version string
}

// Next is a company's next state, as its administrators edit it.
type Next struct {
	Draft     verify.StateDraft
	Revision  int64     // 0 when never saved: made now
	From      int64     // the serial of the state it was made from, 0 for the defaults (when never saved)
	UpdatedBy string    // the email of the administrator who saved it last
	UpdatedAt time.Time // when
}

// NextState is a company's next state, for one of its administrators.
func NextState(ctx context.Context, s *store.Store, accountID, companyID string, def Defaults) (Next, error) {
	var n Next
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var err error
		n, err = nextState(ctx, tx, companyID, def)
		return err
	})
	return n, err
}

func nextState(ctx context.Context, tx pgx.Tx, companyID string, def Defaults) (Next, error) {
	var n Next
	var body []byte
	err := tx.QueryRow(ctx, `SELECT n.body, n.revision, coalesce(a.email, ''), n.updated_at FROM next_states n
	                         LEFT JOIN accounts a ON a.id = n.updated_by WHERE n.company_id = $1`, companyID).
		Scan(&body, &n.Revision, &n.UpdatedBy, &n.UpdatedAt)
	switch {
	case err == nil:
		return n, json.Unmarshal(body, &n.Draft, json.RejectUnknownMembers(true))
	case !errors.Is(err, pgx.ErrNoRows):
		return n, err
	}
	// Never saved: made from the newest state, as the computers have it
	var raw []byte
	err = tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
	                        ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&raw)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		n.Draft = verify.StateDraft{Release: def.Release, Version: verify.Version{Name: def.Version},
			Settings: verify.DefaultSettings()}.Filled()
		return n, nil
	case err != nil:
		return n, err
	}
	var signed verify.Signed
	if err := json.Unmarshal(raw, &signed); err != nil {
		return n, err
	}
	st, err := verify.ParseState(signed.Statement) // checked as it was taken; read again as this server reads it now
	if err != nil {
		return n, err
	}
	n.Draft, n.From = verify.DraftOf(st).Filled(), st.Serial
	return n, nil
}

// SaveNext saves the company's next state, edited by one of its administrators from the revision given (0 for one
// never saved), and returns the new revision. When another was saved meanwhile, nothing is: ErrChanged.
func SaveNext(ctx context.Context, s *store.Store, accountID, companyID string, revision int64, d verify.StateDraft) (int64, error) {
	d = d.Filled()
	if err := d.Check(); err != nil {
		return 0, err
	}
	body, err := verify.Marshal(d)
	if err != nil {
		return 0, err
	}
	if len(body) > MaxDraft {
		return 0, ErrTooLarge
	}
	var next int64
	err = s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var tag interface{ RowsAffected() int64 }
		var err error
		if revision == 0 {
			tag, err = tx.Exec(ctx, `INSERT INTO next_states (company_id, body, revision, updated_by) VALUES ($1, $2, 1, $3)
			                         ON CONFLICT (company_id) DO NOTHING`, companyID, body, accountID)
		} else {
			tag, err = tx.Exec(ctx, `UPDATE next_states SET body = $2, revision = revision + 1, updated_by = $3, updated_at = now()
			                         WHERE company_id = $1 AND revision = $4`, companyID, body, accountID, revision)
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrChanged
		}
		next = revision + 1
		return nil
	})
	return next, err
}

// SendNext sends the company's next state to wmanager-sign, as a waiting draft, and returns the draft's id. It must
// name a release certificate and a version, and be what the administrator saw (the revision given): otherwise
// ErrNoRelease or ErrChanged.
func SendNext(ctx context.Context, s *store.Store, accountID, companyID string, revision int64, def Defaults) (string, error) {
	var id string
	// As the server itself, for the audit log; the account's role is checked first
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		n, err := nextState(ctx, tx, companyID, def)
		if err != nil {
			return err
		}
		if n.Revision != revision {
			return ErrChanged
		}
		if n.Draft.Release == "" || n.Draft.Version.Name == "" {
			return ErrNoRelease
		}
		if err := n.Draft.Check(); err != nil {
			return err
		}
		body, err := verify.Marshal(n.Draft)
		if err != nil {
			return err
		}
		var waiting int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM drafts WHERE company_id = $1`, companyID).Scan(&waiting); err != nil {
			return err
		}
		if waiting >= MaxDrafts {
			return ErrTooMany
		}
		if err := tx.QueryRow(ctx, `INSERT INTO drafts (company_id, type, body, created_by) VALUES ($1, 'state', $2, $3) RETURNING id`,
			companyID, body, accountID).Scan(&id); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "state.sent",
			map[string]any{"draft": id, "revision": n.Revision, "computers": len(n.Draft.Computers), "files": len(n.Draft.Files)})
		return err
	})
	return id, err
}
