package statements

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// The next state as the panel edits it (stage 4a, docs/state.md): one draft per company, made from the newest state
// the server has (or, for a company without one, from today's example settings and the agent the server has),
// edited by its administrators, and sent to wmanager-sign as a waiting draft, which is what is signed. Every edit
// and send names what the administrator saw (Next.Seen): when anything changed it meanwhile (another
// administrator's edit, a new state, another agent on the server), nothing is done, and ErrChanged says so.

// Errors of the next state.
var (
	ErrChanged    = errors.New("statements: the next state was changed meanwhile")
	ErrNoRelease  = errors.New("statements: the next state names no release certificate or no wmanager version")
	ErrUnreadable = errors.New("statements: the newest state can't be read")
	// ErrNextEdited is a next state with changes of its own not signed yet, or a state draft waiting: an action that
	// drafts a state with others refuses then (NextDraft; decided 2026-12-14: they are sent or undone first)
	ErrNextEdited = errors.New("statements: the next state has changes not signed yet")
	// ErrNoState is a company without a state yet, for an action that changes it
	ErrNoState = errors.New("statements: the company has no state yet")
)

// Defaults are what a company's draft names when it names none, besides today's example settings: the SHA-256 of
// the release certificate and wmanager's version, those of the agent the server has (WMANAGER_AGENT_DIR), until
// the version's page sets them. Either may be empty, when the server has no agent.
type Defaults struct {
	Release string
	Version string
}

// Next is a company's next state, as its administrators edit it.
type Next struct {
	Draft     verify.StateDraft
	Seen      string          // the SHA-256 of the draft as it is now, which an edit or a send names
	Revision  int64           // how many times it was saved, 0 when never: made now
	Base      verify.Position // the state it was made from; zero for the defaults
	Newest    verify.Position // the newest state the server has; zero for none
	UpdatedBy string          // the email of the administrator who saved it last
	UpdatedAt time.Time       // when
	// Computers is how many computers the company has; Old how many of them have an agent that refuses a state with
	// maintenance (v1.0's: verify.MaintenanceLevel); OldAudit how many refuse one with the audit log's period (v1.2's
	// and before: verify.AuditKeepLevel); OldNetworks how many refuse one with networks (v1.3's and before:
	// verify.NetworksLevel); OldInstallHash how many refuse one with a Chocolatey install script's SHA-256
	// (verify.InstallHashLevel); OldActivity how many refuse one with the statistics' member (v1.4's and before:
	// verify.ActivityLevel)
	Computers, Old, OldAudit, OldNetworks, OldInstallHash, OldActivity int
	// Activity is the newest state's statistics member, as the computers have it (nil: none, no state, or one this
	// server can't read): its announced day is what a start is counted from while gathering stays on
	Activity *verify.Activity
}

// Behind says whether a newer state than the one it was made from is kept since: what that one changed isn't in it.
func (n Next) Behind() bool { return n.Revision > 0 && n.Base != n.Newest }

// NextState is a company's next state, for one of its administrators.
func NextState(ctx context.Context, s *store.Store, accountID, companyID string, def Defaults) (Next, error) {
	var n Next
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		var err error
		n, err = nextState(ctx, tx, companyID, def, false)
		return err
	})
	return n, err
}

// nextState reads the next state; with lock, its row stays locked until the transaction ends.
func nextState(ctx context.Context, tx pgx.Tx, companyID string, def Defaults, lock bool) (Next, error) {
	return nextStateOf(ctx, tx, companyID, def, lock, false)
}

// nextStateOf reads the next state, or with fresh the one made from the newest state, as if never saved.
func nextStateOf(ctx context.Context, tx pgx.Tx, companyID string, def Defaults, lock, fresh bool) (Next, error) {
	var n Next
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT admins, serial, signed FROM statements WHERE company_id = $1 AND type = 'state'
	                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&n.Newest.Admins, &n.Newest.Serial, &raw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return n, err
	}
	q := `SELECT n.body, n.revision, n.base_admins, n.base_serial, coalesce(a.email, ''), n.updated_at FROM next_states n
	      LEFT JOIN accounts a ON a.id = n.updated_by WHERE n.company_id = $1`
	if lock {
		q += ` FOR UPDATE OF n`
	}
	var body []byte
	if fresh {
		err = pgx.ErrNoRows
	} else {
		err = tx.QueryRow(ctx, q, companyID).Scan(&body, &n.Revision, &n.Base.Admins, &n.Base.Serial, &n.UpdatedBy, &n.UpdatedAt)
	}
	switch {
	case err == nil:
		if err := json.Unmarshal(body, &n.Draft, json.RejectUnknownMembers(true)); err != nil {
			return n, err
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return n, err
	case raw == nil: // never saved, no state: today's example settings
		n.Draft = verify.StateDraft{Settings: verify.DefaultSettings()}
	default: // never saved: made from the newest state, as the computers have it
		var signed verify.Signed
		if err := json.Unmarshal(raw, &signed); err != nil {
			return n, err
		}
		st, err := verify.ParseState(signed.Statement) // checked when kept; read as this server reads states now
		if err != nil {
			return n, fmt.Errorf("%w: %v", ErrUnreadable, err)
		}
		n.Draft, n.Base = verify.DraftOf(st), st.Position()
	}
	// Once every computer takes it (their agents v1.1's), the maintenance starts as the default, the restart in the
	// window on (decided 2026-12-02), for an administrator to change before signing; none before: a computer of
	// v1.0 would refuse the state
	if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE state_level < $2),
	                                   count(*) FILTER (WHERE state_level < $3), count(*) FILTER (WHERE state_level < $4),
	                                   count(*) FILTER (WHERE state_level < $5), count(*) FILTER (WHERE state_level < $6)
	                            FROM computers WHERE company_id = $1`,
		companyID, verify.MaintenanceLevel, verify.AuditKeepLevel, verify.NetworksLevel, verify.InstallHashLevel,
		verify.ActivityLevel).Scan(&n.Computers, &n.Old, &n.OldAudit, &n.OldNetworks, &n.OldInstallHash, &n.OldActivity); err != nil {
		return n, err
	}
	// The newest state as this server reads states now: its statistics' member for the panel (what a start is counted
	// from); one it can't read fails only what needs it (the maintenance of a draft without any)
	var newest *verify.State
	var unreadable error
	if raw != nil {
		if newest, unreadable = stateOf(raw); unreadable == nil {
			n.Activity = newest.Activity
		}
	}
	if n.Draft.Maintenance == nil {
		// A draft saved before the newest state had it keeps the newest's: none is dropped unseen
		if unreadable != nil {
			return n, unreadable
		}
		if newest != nil && newest.Maintenance != nil {
			n.Draft.Maintenance = newest.Maintenance
		}
		if n.Draft.Maintenance == nil && n.Computers > 0 && n.Old == 0 {
			n.Draft.Maintenance = verify.DefaultMaintenance()
		}
	}
	// What isn't named yet is the server's agent's, until the version's page sets it
	if n.Draft.Release == "" {
		n.Draft.Release = def.Release
	}
	if n.Draft.Version.Name == "" {
		n.Draft.Version.Name = def.Version
	}
	n.Draft = n.Draft.Filled()
	body, err = verify.Marshal(n.Draft)
	if err != nil {
		return n, err
	}
	h := sha256.Sum256(body)
	n.Seen = hex.EncodeToString(h[:])
	return n, nil
}

// NewestActivity is the statistics' member of a company's newest state, as its computers have it (nil: none, or no
// state; ErrUnreadable, one this server can't read): the notice the employee's own page shows (v1.5, part 44e-4). Its
// caller checked who asks (records.BoundEmployee).
func NewestActivity(ctx context.Context, s *store.Store, companyID string) (*verify.Activity, error) {
	var raw []byte
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
		                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil || raw == nil {
		return nil, err
	}
	st, err := stateOf(raw)
	if err != nil {
		return nil, err
	}
	return st.Activity, nil
}

// stateOf is a signed state as stored, read as this server reads states now.
func stateOf(raw []byte) (*verify.State, error) {
	var signed verify.Signed
	if err := json.Unmarshal(raw, &signed); err != nil {
		return nil, err
	}
	st, err := verify.ParseState(signed.Statement)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreadable, err)
	}
	return st, nil
}

// EditNext changes the company's next state, for one of its administrators who saw it as seen (Next.Seen): edit
// changes the draft, which is then checked as its state will be (verify.StateDraft.Check) and saved, with the files
// given (kept by their hash, as PutFile keeps them), all at once: a change refused keeps no file. When it isn't as
// seen any more, nothing is changed: ErrChanged. An error of edit is returned as it is.
func EditNext(ctx context.Context, s *store.Store, accountID, companyID, seen string, def Defaults,
	edit func(*verify.StateDraft) error, files ...[]byte) (Next, error) {
	return editNext(ctx, s, accountID, companyID, seen, def, edit, nil, files...)
}

// RenameNextGroup renames a group of the next state (RenameGroup) as EditNext edits it, and keeps the rename with it:
// once the state signed from it is kept, the rights given by the group's name follow it (followGroups).
func RenameNextGroup(ctx context.Context, s *store.Store, accountID, companyID, seen string, def Defaults, from, to string) (Next, error) {
	return editNext(ctx, s, accountID, companyID, seen, def, func(d *verify.StateDraft) error { return RenameGroup(d, from, to) },
		&GroupEdit{From: from, To: to})
}

// RemoveNextGroup removes a group of the next state (RemoveGroup) as EditNext edits it, and keeps the removal with it:
// once the state signed from it is kept, the rights given by the group's name go (followGroups).
func RemoveNextGroup(ctx context.Context, s *store.Store, accountID, companyID, seen string, def Defaults, name string) (Next, error) {
	name = strings.TrimSpace(name)
	return editNext(ctx, s, accountID, companyID, seen, def, func(d *verify.StateDraft) error { return RemoveGroup(d, name) },
		&GroupEdit{From: name})
}

// editNext is EditNext, which keeps edited (when not nil) after the next state's group edits.
func editNext(ctx context.Context, s *store.Store, accountID, companyID, seen string, def Defaults,
	edit func(*verify.StateDraft) error, edited *GroupEdit, files ...[]byte) (Next, error) {
	for _, f := range files {
		if len(f) > MaxFile {
			return Next{}, ErrTooLarge
		}
	}
	var out Next
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		n, err := nextState(ctx, tx, companyID, def, true)
		if err != nil {
			return err
		}
		if n.Seen != seen {
			return ErrChanged
		}
		if err := edit(&n.Draft); err != nil {
			return err
		}
		if needsMACs(n.Draft) { // the wake action's targets' MAC addresses, as their newest inventories give them
			macs, err := cableMACs(ctx, tx, companyID)
			if err != nil {
				return err
			}
			fillMACs(&n.Draft, macs)
		}
		n.Draft = n.Draft.Filled()
		if err := n.Draft.Check(); err != nil {
			return err
		}
		body, err := verify.Marshal(n.Draft)
		if err != nil {
			return err
		}
		if len(body) > MaxDraft {
			return ErrTooLarge
		}
		for _, f := range files {
			h := sha256.Sum256(f)
			if _, err := tx.Exec(ctx, `INSERT INTO files (company_id, hash, content) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
				companyID, h[:], f); err != nil {
				return err
			}
		}
		if n.Revision == 0 {
			tag, err := tx.Exec(ctx, `INSERT INTO next_states (company_id, body, revision, base_admins, base_serial, updated_by)
			                          VALUES ($1, $2, 1, $3, $4, $5) ON CONFLICT (company_id) DO NOTHING`,
				companyID, body, n.Base.Admins, n.Base.Serial, accountID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 { // another's first edit, just now
				return ErrChanged
			}
		} else if _, err := tx.Exec(ctx, `UPDATE next_states SET body = $2, revision = revision + 1, updated_by = $3,
		                                   updated_at = now() WHERE company_id = $1`, companyID, body, accountID); err != nil {
			return err
		}
		if edited != nil {
			if err := keepGroupEdit(ctx, tx, companyID, *edited); err != nil {
				return err
			}
		}
		out, err = nextState(ctx, tx, companyID, def, false)
		return err
	})
	return out, err
}

// keepGroupEdit keeps a group's edit after the next state's (its row there and locked), with an ID of its own; past
// MaxGroupEdits waiting, ErrTooManyGroupEdits (the caller's transaction then keeps nothing of the edit).
func keepGroupEdit(ctx context.Context, tx pgx.Tx, companyID string, e GroupEdit) error {
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT group_edits FROM next_states WHERE company_id = $1`, companyID).Scan(&raw); err != nil {
		return err
	}
	var es []GroupEdit
	if err := json.Unmarshal(raw, &es); err != nil {
		return err
	}
	if len(es) >= MaxGroupEdits {
		return ErrTooManyGroupEdits
	}
	e.ID = rand.Text()
	raw, err := json.Marshal(append(es, e))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE next_states SET group_edits = $2 WHERE company_id = $1`, companyID, raw)
	return err
}

// SendNext sends the company's next state, as the administrator saw it (seen), to wmanager-sign as a waiting draft,
// and returns the draft's id. It must name a release certificate and a version: ErrNoRelease; ErrChanged when it
// isn't as seen any more. Its people's new keys are taken in wmanager-sign with their fingerprints typed.
func SendNext(ctx context.Context, s *store.Store, accountID, companyID, seen string, def Defaults) (string, error) {
	var id string
	// As the server itself, for the audit log; the account's role is checked first
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, true); err != nil {
			return err
		}
		// The company's row first, as NextDraft takes it: one state draft from a base at a time
		if _, err := tx.Exec(ctx, `SELECT 1 FROM companies WHERE id = $1 FOR NO KEY UPDATE`, companyID); err != nil {
			return err
		}
		n, err := nextState(ctx, tx, companyID, def, true)
		if err != nil {
			return err
		}
		switch {
		case n.Seen != seen:
			return ErrChanged
		case n.Draft.Release == "" || n.Draft.Version.Name == "":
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
		// With the next state's group edits, which the state signed from it does to the rights (followGroups)
		if err := tx.QueryRow(ctx, `INSERT INTO drafts (company_id, type, body, created_by, from_next, group_edits)
		                            VALUES ($1, 'state', $2, $3, true,
		                                    coalesce((SELECT group_edits FROM next_states WHERE company_id = $1), '[]'))
		                            RETURNING id`, companyID, body, accountID).Scan(&id); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "state.sent",
			map[string]any{"draft": id, "revision": n.Revision, "seen": n.Seen, "computers": len(n.Draft.Computers),
				"files": len(n.Draft.Files)})
		return err
	})
	return id, err
}

// NextDraft is, in the caller's transaction (the server's own, the administrator checked: SaveDraftsWith), the next
// state changed by edit, as a draft to sign with the action's others (v1.3, 31b-2: a computer given, its groups); nil
// when edit changes nothing: in the newest state with nothing pending, or, while a state draft sent from the next
// state waits, in it, every other waiting state draft and the next state (it will be so once signed). Otherwise
// refused (ErrNextEdited) while the next state differs from the newest (edited, or sent and not signed yet) or a
// state draft waits, as their changes would go with the action's unseen. Made from the newest state as signed, none
// of the editor's defaults added (a maintenance the administrator didn't see); the next state saved as drafted, the
// draft sent from it, as EditNext and SendNext do. One at a time for a company, as a state is kept: the caller takes
// no lock before it that a state's keeping takes after the company's (the audit log's head, an employee, a record).
func NextDraft(ctx context.Context, tx pgx.Tx, accountID, companyID string, def Defaults, edit func(*verify.StateDraft) error) (*NewDraft, error) {
	// The company's row first: the next state's may not be there yet
	if _, err := tx.Exec(ctx, `SELECT 1 FROM companies WHERE id = $1 FOR NO KEY UPDATE`, companyID); err != nil {
		return nil, err
	}
	n, err := nextState(ctx, tx, companyID, def, true) // its row locked
	if err != nil {
		return nil, err
	}
	fresh, err := nextStateOf(ctx, tx, companyID, def, false, true)
	if err != nil {
		return nil, err
	}
	if fresh.Newest == (verify.Position{}) {
		return nil, ErrNoState
	}
	var waiting bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM drafts WHERE company_id = $1 AND type = 'state')`, companyID).Scan(&waiting); err != nil {
		return nil, err
	}
	// unchanged is a draft edit changes nothing in
	unchanged := func(d verify.StateDraft) (bool, error) {
		d = d.Filled()
		before, err := verify.Marshal(d)
		if err != nil {
			return false, err
		}
		d.Computers = slices.Clone(d.Computers)
		if err := edit(&d); err != nil {
			return false, err
		}
		after, err := verify.Marshal(d.Filled())
		return bytes.Equal(before, after), err
	}
	same, err := unchanged(n.Draft)
	if err != nil {
		return nil, err
	}
	if n.Seen != fresh.Seen || waiting {
		// Pending: the same only in a sent next state, and every waiting state draft, too
		if !same {
			return nil, ErrNextEdited
		}
		rows, err := tx.Query(ctx, `SELECT body, from_next FROM drafts WHERE company_id = $1 AND type = 'state'`, companyID)
		if err != nil {
			return nil, err
		}
		type stateDraft struct {
			body     []byte
			fromNext bool
		}
		ds, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (stateDraft, error) {
			var d stateDraft
			return d, r.Scan(&d.body, &d.fromNext)
		})
		if err != nil {
			return nil, err
		}
		sent := false
		for _, w := range ds {
			var d verify.StateDraft
			if json.Unmarshal(w.body, &d) != nil {
				return nil, ErrNextEdited
			}
			if ok, err := unchanged(d); err != nil || !ok {
				return nil, ErrNextEdited
			}
			sent = sent || w.fromNext
		}
		if !sent {
			return nil, ErrNextEdited
		}
		return nil, nil
	}
	if same {
		return nil, nil
	}
	st, err := newestState(ctx, tx, companyID)
	if err != nil {
		return nil, err
	}
	d := verify.DraftOf(st)
	if err := edit(&d); err != nil {
		return nil, err
	}
	fillMACs(&d, nil) // (a computer no longer one the wake action may wake keeps none; none taken from inventories)
	d = d.Filled()
	body, err := verify.Marshal(d)
	if err != nil {
		return nil, err
	}
	switch {
	case d.Release == "" || d.Version.Name == "":
		return nil, ErrNoRelease
	case len(body) > MaxDraft:
		return nil, ErrTooLarge
	}
	if err := d.Check(); err != nil {
		return nil, err
	}
	if n.Revision == 0 {
		tag, err := tx.Exec(ctx, `INSERT INTO next_states (company_id, body, revision, base_admins, base_serial, updated_by)
		                          VALUES ($1, $2, 1, $3, $4, $5) ON CONFLICT (company_id) DO NOTHING`,
			companyID, body, fresh.Newest.Admins, fresh.Newest.Serial, accountID)
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() != 1 { // another's first edit, just now
			return nil, ErrNextEdited
		}
	} else if _, err := tx.Exec(ctx, `UPDATE next_states SET body = $2, revision = revision + 1, base_admins = $3, base_serial = $4,
	                                   updated_by = $5, updated_at = now() WHERE company_id = $1`,
		companyID, body, fresh.Newest.Admins, fresh.Newest.Serial, accountID); err != nil {
		return nil, err
	}
	h := sha256.Sum256(body)
	return &NewDraft{Type: verify.TypeState, Body: body, sent: map[string]any{"revision": n.Revision + 1,
		"seen": hex.EncodeToString(h[:]), "computers": len(d.Computers), "files": len(d.Files)}}, nil
}

// newestState is the company's newest state, as kept.
func newestState(ctx context.Context, tx pgx.Tx, companyID string) (*verify.State, error) {
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
	                            ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&raw); err != nil {
		return nil, err
	}
	var signed verify.Signed
	if err := json.Unmarshal(raw, &signed); err != nil {
		return nil, err
	}
	st, err := verify.ParseState(signed.Statement)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreadable, err)
	}
	return st, nil
}

// settleNext drops the company's next state when the state just kept is it: the next one is made from that state
// again. One that differs stays: made from the state kept when that came from a draft sent from it (sent, then
// edited on), otherwise Behind. It says which group edits the state kept does (followGroups), in their order: those
// still waiting in the next state that the draft it was signed from had (sent), or, the state being the next state,
// all of them; they are no longer waiting then. Another draft sent from it, kept before, did the others.
func settleNext(ctx context.Context, tx pgx.Tx, companyID string, st *verify.State, fromNext bool, sent []GroupEdit) ([]GroupEdit, error) {
	var body, raw []byte
	err := tx.QueryRow(ctx, `SELECT body, group_edits FROM next_states WHERE company_id = $1 FOR UPDATE`, companyID).Scan(&body, &raw)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, err
	}
	var d verify.StateDraft
	if err := json.Unmarshal(body, &d, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	var waiting []GroupEdit
	if err := json.Unmarshal(raw, &waiting); err != nil {
		return nil, err
	}
	// As it was read: what it doesn't name yet, the state signed from it does
	if d.Release == "" {
		d.Release = st.Release
	}
	if d.Maintenance == nil {
		d.Maintenance = st.Maintenance
	}
	if d.Version.Name == "" {
		d.Version.Name = st.Version.Name
	}
	// The statistics' member (v1.5, part 44e-2): its announced day is the state's, as wmanager-sign set it. A draft
	// without it keeps none: each draft is sent from the next state (or drafted into it), so a state kept with the
	// member and a next state without it means an administrator took it out since
	compared := d
	if d.Activity != nil && st.Activity != nil {
		a := *d.Activity
		a.Announced = st.Activity.Announced
		compared.Activity = &a
	}
	saved, err1 := verify.Marshal(compared.Filled())
	kept, err2 := verify.Marshal(verify.DraftOf(st).Filled())
	if err1 == nil && err2 == nil && bytes.Equal(saved, kept) {
		_, err = tx.Exec(ctx, `DELETE FROM next_states WHERE company_id = $1`, companyID)
		return waiting, err
	}
	switch {
	case fromNext:
		var done, left []GroupEdit
		for _, e := range waiting {
			if slices.ContainsFunc(sent, func(x GroupEdit) bool { return x.ID == e.ID }) {
				done = append(done, e)
			} else {
				left = append(left, e)
			}
		}
		if raw, err = json.Marshal(append([]GroupEdit{}, left...)); err != nil {
			return nil, err
		}
		_, err = tx.Exec(ctx, `UPDATE next_states SET base_admins = $2, base_serial = $3, group_edits = $4 WHERE company_id = $1`,
			companyID, st.Admins, st.Serial, raw)
		return done, err
	}
	return nil, nil
}
