// Package statements keeps what wmanager-sign signs besides admin lists: the drafts made in the panel, the files
// they name by hash, the signed states the server hands out, and the secrets' values. It checks each statement it
// takes the way a computer will (verify), against the company's stored chain, so a broken one never reaches a
// computer; what makes it count is the computers' own check.
package statements

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// Limits.
const (
	MaxDraft  = 8 << 20 // a draft's JSON, as large as the largest statement
	MaxFile   = 8 << 20 // a file's content (larger files come with add-file)
	MaxDrafts = 100     // drafts waiting in a company
)

// Errors.
var (
	ErrNotAdmin   = chains.ErrNotAdmin
	ErrNotMember  = chains.ErrNotMember
	ErrNoChain    = errors.New("statements: the company has no admin list yet")
	ErrBadDraft   = errors.New("statements: a draft is a JSON object of a known type")
	ErrTooMany    = errors.New("statements: too many drafts waiting")
	ErrTooLarge   = errors.New("statements: too large")
	ErrNoFile     = errors.New("statements: no such file")
	ErrNoDraft    = errors.New("statements: no such draft")
	ErrMissing    = errors.New("statements: the statement names files or secrets the server doesn't have")
	ErrNewer      = errors.New("statements: the server has a state with that serial already")
	ErrBadSecret  = errors.New("statements: a secret's value doesn't match its hash in the state")
	ErrWrongPlace = errors.New("statements: the state names another server")
	// ErrJobLevel is a job with an item or values for a computer whose agent doesn't take them (verify.JobValuesLevel)
	ErrJobLevel = errors.New("statements: a job with values for a computer whose agent is too old to take it")
	// ErrNotItem is a job naming a library item whose script isn't the item's text
	ErrNotItem = errors.New("statements: the job's script isn't the library item it names")
	// ErrEmployeeLeft is employee-join or employee-adopt for an employee of the list who left (v1.3, 31b): their
	// account would be made or marked again after their leave
	ErrEmployeeLeft = errors.New("statements: a job making or adopting an account of an employee who left")
)

// member checks that the account is in the company, and an administrator when admin is set.
func member(ctx context.Context, tx pgx.Tx, accountID, companyID string, admin bool) error {
	r, err := chains.Role(ctx, tx, accountID, companyID)
	switch {
	case err != nil:
		return err
	case r == "":
		return ErrNotMember
	case admin && r != "admin":
		return ErrNotAdmin
	}
	return nil
}

// Draft is a change waiting for wmanager-sign. Drafts lists them without their bodies, which DraftBody gives.
type Draft struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Body      []byte    `json:"body,omitzero"` // the exact JSON the panel made
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	// Batch is the drafts made together by one action of the panel (v1.3, 31b), which wmanager-sign signs together,
	// in the order Drafts gives; "" for a draft made alone
	Batch string `json:"batch,omitzero"`
}

// NewDraft is a draft to keep: its type and body, and its key (Once; "" for none): one draft of a key waits at a
// time (v1.3, 31b: a leave's on a computer, so a second click drafts nothing more). A state drafted from the next
// state (NextDraft) is sent as SendNext sends it.
type NewDraft struct {
	Type string
	Body []byte
	Once string
	sent map[string]any // the next state sent: its audit entry's details
}

// ErrDrafted is a draft whose key another waiting draft has.
var ErrDrafted = errors.New("statements: a draft of that key waits already")

// SaveDraft keeps a draft made by one of the company's administrators.
func SaveDraft(ctx context.Context, s *store.Store, accountID, companyID, typ string, body []byte) (string, error) {
	ids, err := SaveDrafts(ctx, s, accountID, companyID, []NewDraft{{Type: typ, Body: body}})
	if err != nil {
		return "", err
	}
	return ids[0], nil
}

// SaveDrafts keeps drafts made together by one of the company's administrators, in their order: two or more are a
// batch, which wmanager-sign signs together. All are kept or none.
func SaveDrafts(ctx context.Context, s *store.Store, accountID, companyID string, ds []NewDraft) ([]string, error) {
	return SaveDraftsWith(ctx, s, accountID, companyID, ds, nil)
}

// SaveDraftsWith keeps drafts as SaveDrafts does, with what else changes with them (with: run first, in the same
// transaction, the server's own then, once the administrator is checked; the drafts it gives go first): all of it is
// done, or none.
func SaveDraftsWith(ctx context.Context, s *store.Store, accountID, companyID string, ds []NewDraft,
	with func(context.Context, pgx.Tx) ([]NewDraft, error)) ([]string, error) {
	if len(ds) == 0 && with == nil { // none, only with what else changes
		return nil, ErrBadDraft
	}
	for _, d := range ds {
		if len(d.Body) > MaxDraft {
			return nil, ErrTooLarge
		}
		if !slices.Contains([]string{verify.TypeState, verify.TypeJob, verify.TypeStop, verify.TypeLost, verify.TypeFound}, d.Type) ||
			!jsontext.Value(d.Body).IsValid() || jsontext.Value(d.Body).Kind() != '{' {
			return nil, ErrBadDraft
		}
	}
	var ids []string
	who := store.Who{Account: accountID}
	if with != nil {
		who = store.System
	}
	err := s.Tx(ctx, who, func(tx pgx.Tx) error {
		ids = nil
		if with != nil { // the server's own transaction: who asks checked first
			if err := member(ctx, tx, accountID, companyID, true); err != nil {
				return err
			}
			first, err := with(ctx, tx)
			if err != nil {
				return err
			}
			return saveDrafts(ctx, tx, accountID, companyID, append(first, ds...), &ids)
		}
		return saveDrafts(ctx, tx, accountID, companyID, ds, &ids)
	})
	if pe := (*pgconn.PgError)(nil); errors.As(err, &pe) && pe.Code == "23505" && pe.ConstraintName == "drafts_once" {
		return nil, ErrDrafted
	}
	return ids, err
}

// WaitingOnce are the keys of the company's waiting drafts that begin with the prefix, for one of its
// administrators.
func WaitingOnce(ctx context.Context, s *store.Store, accountID, companyID, prefix string) ([]string, error) {
	var out []string
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT once_key FROM drafts WHERE company_id = $1 AND starts_with(once_key, $2)`, companyID, prefix)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// Joining is how many employee-join and employee-adopt jobs for the computer wait (v1.3, 31b-3: a reset now would
// remove the account they make or mark, one the inventory doesn't show yet): drafted from the panel; signed with a run
// not ended (one waiting past its expiry aside); or done since the computer's newest inventory, which shows the
// account only from the next (or, within a day, until the newest inventory shows the account with its mark: a report
// kept after the run may be older than it, or keep the accounts of one before). For one of the company's
// administrators.
func Joining(ctx context.Context, s *store.Store, accountID, companyID, computerID string, now time.Time) (int, error) {
	var n int
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			SELECT (SELECT count(*) FROM drafts WHERE company_id = $1
			          AND ((starts_with(once_key, 'employee-join:') AND right(once_key, length($2) + 1) = ':' || $2)
			            OR (starts_with(once_key, 'employee-adopt:') AND strpos(once_key, ':' || $2 || ':') > 0)))
			     + (SELECT count(*) FROM job_runs r WHERE r.company_id = $1 AND r.computer_id = $2
			          AND r.item IN ('employee-join', 'employee-adopt')
			          AND ((r.status = 'running') OR (r.status = 'waiting' AND r.expires > $3)
			            OR (r.status = 'done' AND r.exit_code = 0 AND (r.ended_at > coalesce(
			                  (SELECT i.reported_at FROM inventories i WHERE i.company_id = $1 AND i.computer_id = $2), '-infinity')
			                OR (r.ended_at > $3 - interval '1 day' AND NOT EXISTS (
			                  SELECT 1 FROM inventories i, jsonb_each(CASE WHEN jsonb_typeof(i.inventory->'local_accounts') = 'object'
			                                                              THEN i.inventory->'local_accounts' ELSE '{}'::jsonb END) a
			                  WHERE i.company_id = $1 AND i.computer_id = $2 AND lower(a.key) = lower(r.job_values->>'account')
			                    AND jsonb_typeof(a.value) = 'object' AND a.value->>'employee' = r.employee))))))`,
			companyID, computerID, now).Scan(&n)
	})
	return n, err
}

// Resetting is a reset of the computer pending (v1.3, 31b-3): drafted from the panel, or signed with a run not ended
// (one waiting past its expiry aside); reset, the computer marked as being reset with none pending (it comes back as a
// new one: the mark stays on this one until it is removed, or comes off as it asks again, not reset). For one of the
// company's administrators.
func Resetting(ctx context.Context, s *store.Store, accountID, companyID, computerID string, now time.Time) (pending, reset bool, err error) {
	err = s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM drafts WHERE company_id = $1 AND once_key = 'reset:' || $2)
			    OR EXISTS (SELECT 1 FROM job_runs WHERE company_id = $1 AND computer_id = $2 AND item = 'reset'
			                 AND (status = 'running' OR (status = 'waiting' AND expires > $3))),
			       EXISTS (SELECT 1 FROM computers WHERE company_id = $1 AND id = $2 AND reset_at IS NOT NULL)`,
			companyID, computerID, now).Scan(&pending, &reset)
	})
	return pending, reset && !pending, err
}

// saveDrafts keeps drafts checked by SaveDrafts in a transaction of the administrator's.
func saveDrafts(ctx context.Context, tx pgx.Tx, accountID, companyID string, ds []NewDraft, ids *[]string) error {
	if err := member(ctx, tx, accountID, companyID, true); err != nil {
		return err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM drafts WHERE company_id = $1`, companyID).Scan(&n); err != nil {
		return err
	}
	if n+len(ds) > MaxDrafts {
		return ErrTooMany
	}
	var batch *string
	if len(ds) > 1 {
		var b string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&b); err != nil {
			return err
		}
		batch = &b
	}
	for i, d := range ds {
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO drafts (company_id, type, body, created_by, batch, place, once_key, from_next)
		                            VALUES ($1, $2, $3, $4, $5, $6, nullif($7, ''), $8) RETURNING id`,
			companyID, d.Type, d.Body, accountID, batch, i, d.Once, d.sent != nil).Scan(&id); err != nil {
			return err
		}
		if d.sent != nil { // as SendNext: the server's own transaction (NextDraft is in one)
			d.sent["draft"] = id
			if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "state.sent", d.sent); err != nil {
				return err
			}
		}
		*ids = append(*ids, id)
	}
	return nil
}

// DraftBody is a waiting draft whole, for one of the company's administrators.
func DraftBody(ctx context.Context, s *store.Store, accountID, companyID, id string) (Draft, error) {
	var d Draft
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT d.id, d.type, d.body, coalesce(a.email, ''), d.created_at FROM drafts d
		                         LEFT JOIN accounts a ON a.id = d.created_by WHERE d.company_id = $1 AND d.id = $2`,
			companyID, id).Scan(&d.ID, &d.Type, &d.Body, &d.CreatedBy, &d.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoDraft
		}
		return err
	})
	return d, err
}

// Drafts is the company's waiting drafts, oldest first, without their bodies, for one of its administrators.
func Drafts(ctx context.Context, s *store.Store, accountID, companyID string) ([]Draft, error) {
	var out []Draft
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT d.id, d.type, coalesce(a.email, ''), d.created_at, coalesce(d.batch::text, '') FROM drafts d
		                            LEFT JOIN accounts a ON a.id = d.created_by
		                            WHERE d.company_id = $1 ORDER BY d.created_at, d.batch NULLS FIRST, d.place, d.id`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Draft, error) {
			var d Draft
			return d, r.Scan(&d.ID, &d.Type, &d.CreatedBy, &d.CreatedAt, &d.Batch)
		})
		return err
	})
	return out, err
}

// PutFile keeps a file of the company, from one of its administrators, and returns its hash.
func PutFile(ctx context.Context, s *store.Store, accountID, companyID string, content []byte) ([32]byte, error) {
	h := sha256.Sum256(content)
	if len(content) > MaxFile {
		return h, ErrTooLarge
	}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO files (company_id, hash, content) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			companyID, h[:], content)
		return err
	})
	return h, err
}

// File is a file of the company by its hash, for one of its members.
func File(ctx context.Context, s *store.Store, accountID, companyID string, hash [32]byte) ([]byte, error) {
	var content []byte
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT content FROM files WHERE company_id = $1 AND hash = $2`, companyID, hash[:]).Scan(&content)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoFile
		}
		return err
	})
	return content, err
}

// Files is files of the company by their hashes, for one of its members, in one query: those kept as text (in the
// database); one added with add-file isn't among them.
func Files(ctx context.Context, s *store.Store, accountID, companyID string, hashes [][32]byte) (map[[32]byte][]byte, error) {
	out := map[[32]byte][]byte{}
	if len(hashes) == 0 {
		return out, nil
	}
	want := make([][]byte, len(hashes))
	for i := range hashes {
		want[i] = hashes[i][:]
	}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT hash, content FROM files WHERE company_id = $1 AND hash = ANY($2)`, companyID, want)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h, content []byte
			if err := rows.Scan(&h, &content); err != nil {
				return err
			}
			out[[32]byte(h)] = content
		}
		return rows.Err()
	})
	return out, err
}

// NewestState is the company's state with the highest serial, for one of its members; nil when there is none.
func NewestState(ctx context.Context, s *store.Store, accountID, companyID string) (*verify.Signed, error) {
	var out *verify.Signed
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
		                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out = new(verify.Signed)
		return json.Unmarshal(raw, out)
	})
	return out, err
}

// Secret is a secret's value typed in wmanager-sign, with the salt it made for it.
type Secret struct {
	Name  string `json:"name"`
	Salt  []byte `json:"salt"`
	Value []byte `json:"value"`
}

// SubmitState takes a state signed by one of the company's administrators: checked against the stored chain and
// the newest state, naming this server, with every file it names kept here and every secret's value here or given
// with it. The draft it was signed from, if any, is done with.
func SubmitState(ctx context.Context, s *store.Store, server, accountID, companyID string, signed verify.Signed,
	draftID string, secrets []Secret) (int64, error) {
	var serial int64
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		// One statement at a time per company, as for admin lists.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM companies WHERE id = $1 FOR NO KEY UPDATE`, companyID); err != nil {
			return err
		}
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		ch, err := chains.Held(ctx, tx, companyID)
		if err != nil {
			return err
		}
		if ch == nil {
			return ErrNoChain
		}
		var newest verify.Position
		err = tx.QueryRow(ctx, `SELECT admins, serial FROM statements WHERE company_id = $1 AND type = 'state'
		                        ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&newest.Admins, &newest.Serial)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		prev, err := NewestStateTx(ctx, tx, companyID) // (whose groups' rights follow to this one's: followGroups)
		if err != nil {
			return err
		}
		st, err := ch.VerifyState(signed, newest)
		if err != nil {
			if errors.Is(err, verify.ErrStatement) && newest.Serial > 0 {
				if p, perr := verify.ParseState(signed.Statement); perr == nil && !newest.Before(p.Position()) {
					return fmt.Errorf("%w (%d, admin list %d)", ErrNewer, newest.Serial, newest.Admins)
				}
			}
			return err
		}
		if server == "" || st.Server != server {
			return ErrWrongPlace
		}
		if err := haveFiles(ctx, tx, companyID, st); err != nil {
			return err
		}
		if err := keepSecrets(ctx, tx, ch.CompanyID(), companyID, st, secrets); err != nil {
			return err
		}
		raw, err := json.Marshal(signed)
		if err != nil {
			return err
		}
		h := signed.Hash()
		// Taken when kept, under the company's row (not when the transaction began, which may be before an audit cut
		// that held the row): an audit cut is judged by the newest state taken before it (retention.CutKeep)
		if _, err := tx.Exec(ctx, `INSERT INTO statements (company_id, hash, type, admins, serial, signed, signed_by, created_by, created_at)
		                           VALUES ($1, $2, 'state', $3, $4, $5, $6, $7, clock_timestamp())`,
			companyID, h[:], st.Admins, st.Serial, raw, signed.Key, accountID); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "23505" {
				return ErrNewer
			}
			return err
		}
		fromNext := false
		var renames []Rename // the groups renamed in the next state it was signed from, when it was
		if draftID != "" {
			var raw []byte
			err := tx.QueryRow(ctx, `DELETE FROM drafts WHERE id = $1 AND company_id = $2 AND type = 'state' RETURNING from_next, renames`,
				draftID, companyID).Scan(&fromNext, &raw)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNoDraft
			}
			if err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &renames); err != nil {
				return err
			}
		}
		if err := settleNext(ctx, tx, companyID, st, fromNext, renames); err != nil {
			return err
		}
		// The rights given by the groups' names, before the audit log's head is taken (as an administrator's change of
		// them takes their rows first)
		followed, err := followGroups(ctx, tx, companyID, prev, st, renames)
		if err != nil {
			return err
		}
		serial = st.Serial
		signer := ch.AdminKeys()[signed.Key].Name
		if _, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "state.signed",
			map[string]any{"serial": st.Serial, "admins": st.Admins, "hash": hex.EncodeToString(h[:]), "signed_by": signed.Key,
				"administrator": signer, "computers": len(st.Computers), "files": len(st.Files)}); err != nil {
			return err
		}
		for _, c := range followed {
			action := "rights.group_renamed"
			if c.To == "" {
				action = "rights.group_removed"
			}
			if _, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, action,
				c.details()); err != nil {
				return err
			}
		}
		return nil
	})
	return serial, err
}

func haveFiles(ctx context.Context, tx pgx.Tx, companyID string, st *verify.State) error {
	var want [][]byte
	for _, h := range st.Files {
		b, _ := hex.DecodeString(h)
		want = append(want, b)
	}
	if len(want) == 0 {
		return nil
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(DISTINCT hash) FROM (
	                               SELECT hash FROM files WHERE company_id = $1 AND hash = ANY($2)
	                               UNION SELECT hash FROM stored_files WHERE company_id = $1 AND hash = ANY($2)) f`,
		companyID, want).Scan(&n); err != nil {
		return err
	}
	distinct := map[string]bool{}
	for _, h := range st.Files {
		distinct[h] = true
	}
	if n != len(distinct) {
		return fmt.Errorf("%w: %d of %d files", ErrMissing, len(distinct)-n, len(distinct))
	}
	return nil
}

// keepSecrets keeps the values given with a state, each checked against the hash the state names for it, and
// checks that every secret the state names has a value here.
func keepSecrets(ctx context.Context, tx pgx.Tx, companyHex, companyID string, st *verify.State, given []Secret) error {
	for _, sec := range given {
		want, ok := st.Secrets[sec.Name]
		if !ok || len(sec.Salt) != verify.SecretSaltSize || verify.SecretHash(companyHex, sec.Name, sec.Salt, sec.Value) != want {
			return ErrBadSecret
		}
		h, _ := hex.DecodeString(want)
		if _, err := tx.Exec(ctx, `INSERT INTO secrets (company_id, name, hash, salt, value) VALUES ($1, $2, $3, $4, $5)
		                           ON CONFLICT DO NOTHING`, companyID, sec.Name, h, sec.Salt, sec.Value); err != nil {
			return err
		}
	}
	var missing []string
	for name, want := range st.Secrets {
		h, _ := hex.DecodeString(want)
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM secrets WHERE company_id = $1 AND name = $2 AND hash = $3`, companyID, name, h).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			missing = append(missing, name)
			continue
		}
		if err != nil {
			return err
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("%w: the secrets %v", ErrMissing, missing)
	}
	return nil
}

// SecretHash is a secret's value the server has, by its name and the hash a state names: not the value.
type SecretHash struct {
	Name string `json:"name"`
	Hash string `json:"hash"`
}

// SecretHashes is which secrets' values the server has, for one of the company's administrators: so that
// wmanager-sign asks again for a value the server lacks before it signs a state naming it.
func SecretHashes(ctx context.Context, s *store.Store, accountID, companyID string) ([]SecretHash, error) {
	var out []SecretHash
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT name, hash FROM secrets WHERE company_id = $1 ORDER BY name, created_at`, companyID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (SecretHash, error) {
			var sh SecretHash
			var h []byte
			err := r.Scan(&sh.Name, &h)
			sh.Hash = hex.EncodeToString(h)
			return sh, err
		})
		return err
	})
	return out, err
}

// Member checks that the account is one of the company's members.
func Member(ctx context.Context, s *store.Store, accountID, companyID string) error {
	return s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		return member(ctx, tx, accountID, companyID, false)
	})
}

// NewerThan is the company's newest state when it is signed under the company's newest admin list and after the
// position given (a computer's: the admin list and the serial of the state it holds), else nil: for the server's
// own work (an agent's poll), as stored, unchecked here, since the computer checks it itself. A state under an
// earlier list isn't sent: a computer that takes the newest list wouldn't take it, and would ask again and again.
func NewerThan(ctx context.Context, s *store.Store, companyID string, held verify.Position) (*verify.Signed, error) {
	var out *verify.Signed
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
		                           AND (admins, serial) > ($2, $3)
		                           AND admins = (SELECT max(sequence) FROM admin_lists WHERE company_id = $1)
		                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID, held.Admins, held.Serial).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out = new(verify.Signed)
		return json.Unmarshal(raw, out)
	})
	return out, err
}
