// Package inventory keeps the computers' inventory (requirement 12, docs/agent.md "The inventory"): each one's
// newest report, as it gives it once a day, and when each of its values changed. Reporting needs no signature: the
// computer only tells, so a hacked computer can show false values of its own, and a hacked server false values of
// any, like anything else in the panel.
//
// A report is { version: 1, at, inventory, now, errors } (lib\Inventory.ps1). "inventory" is objects keyed by what
// names them (a section, a drive, a program's name) down to its values: each value has a path, and its changes are
// kept. "now" is what changes all the time, kept only as last seen. "errors" names the sections the computer
// couldn't read: what the server had of them is kept, and no change is made of their going.
package inventory

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/retention"
	"github.com/lechup/wmanager/server/internal/store"
)

// The limits of a report: far above a computer's (a few hundred programs), far below what would cost the server.
// Past them a report is refused; a value past its own (a long text, a long name) is cut or left out instead, so one
// odd value doesn't keep a computer's inventory from the server for good.
const (
	MaxSize    = agentproto.MaxInventory // bytes
	maxTokens  = 50_000
	maxDepth   = 6
	maxKey     = 300
	maxString  = 4096
	maxArray   = 1000
	maxErrors  = 200
	maxChanges = 2000 // of one report: past it, one change says how many
)

// Every is how often at most a computer's report is taken (the payload makes one a day, the action
// inventory-refresh one more): one sooner is answered as taken, and not kept.
const Every = time.Hour

// ErrNotMember is a computer that isn't of a company of the account's (or no such computer).
var ErrNotMember = errors.New("no such computer in the account's companies")

// ErrTooLarge is a report that, with the parts it couldn't read kept as the server had them, is past a report's limits:
// refused (the computer gives a whole one next time), as what is kept is the next report's to compare with.
var ErrTooLarge = fmt.Errorf("a report larger than %d bytes or %d values with the parts it couldn't read kept as the server had them",
	MaxSize, maxTokens)

// Report is a computer's newest report.
type Report struct {
	FirstAt, ReportedAt time.Time
	SaidAt              time.Time // as the computer said it made it (zero when it said none)
	Inventory, Now      map[string]any
	Errors              map[string]string
}

// Change is one value's change: added (Old none), changed, removed (New none), or many (New: how many changed at
// once, past what is kept of one report, Path empty).
type Change struct {
	At       time.Time
	Path     []string
	Kind     string
	Old, New any
}

// Given is a report as a computer gave it, checked (Parse).
type Given struct {
	Version   int               `json:"version"`
	At        string            `json:"at"`
	Inventory map[string]any    `json:"inventory"`
	Now       map[string]any    `json:"now"`
	Errors    map[string]string `json:"errors"`
}

// Parse checks a report as a computer gives it, and cleans it of what PostgreSQL wouldn't keep.
func Parse(raw []byte) (*Given, error) {
	if len(raw) > MaxSize {
		return nil, fmt.Errorf("a report larger than %d bytes", MaxSize)
	}
	// Counted before it is read: many short values would cost far more than the report's size
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	for n := 0; ; n++ {
		if _, err := dec.ReadToken(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("not a report: %w", err)
		}
		if n > maxTokens {
			return nil, fmt.Errorf("a report of more than %d values", maxTokens)
		}
	}
	var g Given
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, fmt.Errorf("not a report: %w", err)
	}
	if g.Version != 1 {
		return nil, fmt.Errorf("a report of version %d (this server takes 1)", g.Version)
	}
	if g.Inventory == nil {
		return nil, errors.New("a report without its inventory")
	}
	if g.Now == nil {
		g.Now = map[string]any{}
	}
	if err := clean(g.Inventory, 1); err != nil {
		return nil, err
	}
	if err := clean(g.Now, 1); err != nil {
		return nil, err
	}
	errs := map[string]string{}
	for k, v := range g.Errors {
		if k = text(k, maxKey); k != "" && len(errs) < maxErrors {
			errs[k] = text(v, maxString)
		}
	}
	g.Errors = errs
	return &g, nil
}

// text is s as kept: without NUL (PostgreSQL's jsonb takes none), cut to most bytes (whole characters).
func text(s string, most int) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) > most {
		s = strings.ToValidUTF8(s[:most], "")
	}
	return s
}

// clean keeps objects down to values, at most maxDepth deep (deeper is refused); a list is a value, of values only.
// A name too long or empty, or a list of lists or objects, is left out; a long text or list is cut.
func clean(m map[string]any, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("a report deeper than %d", maxDepth)
	}
	for k, v := range m {
		if k == "" || len(k) > maxKey || strings.ContainsRune(k, 0) {
			delete(m, k)
			continue
		}
		switch v := v.(type) {
		case map[string]any:
			if err := clean(v, depth+1); err != nil {
				return err
			}
		case []any:
			if len(v) > maxArray {
				v = v[:maxArray]
			}
			ok := true
			for i, e := range v {
				switch e := e.(type) {
				case nil, bool, float64:
				case string:
					v[i] = text(e, maxString)
				default:
					ok = false
				}
			}
			if !ok {
				delete(m, k)
				continue
			}
			m[k] = v
		case string:
			m[k] = text(v, maxString)
		}
	}
	return nil
}

// Leaf is a value of the inventory under its path.
type Leaf struct {
	Path  []string
	Value any
}

// Leaves are the inventory's values, by their paths, in order.
func Leaves(m map[string]any) []Leaf {
	var out []Leaf
	var walk func(m map[string]any, at []string)
	walk = func(m map[string]any, at []string) {
		for k, v := range m {
			p := append(slices.Clone(at), k)
			if sub, ok := v.(map[string]any); ok && len(sub) > 0 {
				walk(sub, p)
				continue
			}
			out = append(out, Leaf{p, v})
		}
	}
	walk(m, nil)
	slices.SortFunc(out, func(a, b Leaf) int { return slices.Compare(a.Path, b.Path) })
	return out
}

func key(p []string) string { return strings.Join(p, "\x00") }

func canon(v any) string {
	b, _ := json.Marshal(v, json.Deterministic(true))
	return string(b)
}

// Take keeps a computer's report: the newest, and the changes of its values from the one before. One within every
// of the one before (Every when 0), or the same one again (an agent started anew), isn't kept: taken reports false.
func Take(ctx context.Context, s *store.Store, c computers.Computer, g *Given, now time.Time, every time.Duration) (taken bool, err error) {
	if every == 0 {
		every = Every
	}
	var said *time.Time
	if t, err := time.Parse(time.RFC3339, g.At); err == nil {
		said = &t
	}
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var raw []byte
		var stored string // the inventory as kept
		var reported time.Time
		var saidBefore *time.Time
		first := now
		err := tx.QueryRow(ctx, `SELECT inventory, first_at, reported_at, said_at FROM inventories WHERE computer_id = $1 FOR UPDATE`,
			c.ID).Scan(&raw, &first, &reported, &saidBefore)
		had := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if had && (now.Sub(reported) < every || said != nil && saidBefore != nil && said.Equal(*saidBefore)) {
			return nil
		}
		taken = true
		if had {
			var old map[string]any
			if err := json.Unmarshal(raw, &old); err != nil {
				return err
			}
			// A part it couldn't read (a section, or a path in one: user_programs/C:\Users\jan) keeps what the
			// server had of it, whatever of it the report has
			restored := false
			for part := range g.Errors {
				restored = restore(old, g.Inventory, strings.Split(part, "/")) || restored
			}
			// Within a report's limits still: Parse checked the report as given only, and each report's parts
			// restored would otherwise add up, report after report
			stored = canon(g.Inventory)
			leaves := Leaves(g.Inventory)
			if restored && (len(stored) > MaxSize || len(leaves) > maxTokens) {
				return ErrTooLarge
			}
			type change struct {
				path     []string
				kind     string
				old, new any
			}
			var changes []change
			was := map[string]Leaf{}
			for _, l := range Leaves(old) {
				was[key(l.Path)] = l
			}
			for _, l := range leaves {
				k := key(l.Path)
				o, ok := was[k]
				delete(was, k)
				switch {
				case !ok:
					changes = append(changes, change{l.Path, "added", nil, canon(l.Value)})
				case canon(o.Value) != canon(l.Value):
					changes = append(changes, change{l.Path, "changed", canon(o.Value), canon(l.Value)})
				}
			}
			gone := slices.SortedFunc(func(yield func(Leaf) bool) {
				for _, o := range was {
					if !yield(o) {
						return
					}
				}
			}, func(a, b Leaf) int { return slices.Compare(a.Path, b.Path) })
			for _, o := range gone {
				changes = append(changes, change{o.Path, "removed", canon(o.Value), nil})
			}
			b := &pgx.Batch{}
			if len(changes) > maxChanges { // not each of them: what one report may cost the server
				b.Queue(`INSERT INTO inventory_changes (computer_id, company_id, at, path, kind, new) VALUES ($1, $2, $3, '{}', 'many', $4)`,
					c.ID, c.Company, now, strconv.Itoa(len(changes)))
			} else {
				for _, ch := range changes {
					b.Queue(`INSERT INTO inventory_changes (computer_id, company_id, at, path, kind, old, new) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
						c.ID, c.Company, now, ch.path, ch.kind, ch.old, ch.new)
				}
			}
			// Changes older than the company's period go (retention.Inventory: 2 years by default; retention.Keeper
			// does the same each day); what is known from on moves with them
			days, err := retention.Days(ctx, tx, c.Company, retention.Inventory)
			if err != nil {
				return err
			}
			cut := retention.Cut(now, days)
			b.Queue(`DELETE FROM inventory_changes WHERE computer_id = $1 AND at < $2`, c.ID, cut)
			if first.Before(cut) {
				first = cut
			}
			if err := tx.SendBatch(ctx, b).Close(); err != nil {
				return err
			}
		}
		if !had {
			stored = canon(g.Inventory)
		}
		_, err = tx.Exec(ctx, `INSERT INTO inventories (computer_id, company_id, first_at, reported_at, said_at, inventory, now, errors)
		                       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		                       ON CONFLICT (computer_id) DO UPDATE SET first_at = $3, reported_at = $4, said_at = $5, inventory = $6,
		                         now = $7, errors = $8`,
			c.ID, c.Company, first, now, said, stored, canon(g.Now), canon(g.Errors))
		if err != nil {
			return err
		}
		if err := noteWaits(ctx, tx, c, g.Now, now); err != nil {
			return err
		}
		if err := records.NoteInventory(ctx, tx, c.Company, c.ID, g.Inventory); err != nil {
			return err
		}
		// The networks its adapters are in (v1.4)
		return networks.Note(ctx, tx, c.Company, c.ID, g.Now, g.Errors, now)
	})
	return taken, err
}

// noteWaits keeps since when each update the report says is waiting has waited (v1.2, requirement 14: the
// compliance report's security updates waiting too long; the report's "now" part keeps no history): an update new
// to the server waits since its kind's oldest that was waiting before (each month's cumulative update replaces the
// last one's id: a computer that installs none still waits since the first), else since now; one no longer waiting
// is forgotten. A report that doesn't tell them (its "waiting" not read) changes nothing; an update that isn't an
// object is left out, a kind not known is "other", at most MaxWaits are kept (one odd value doesn't keep a
// computer's inventory away).
func noteWaits(ctx context.Context, tx pgx.Tx, c computers.Computer, now map[string]any, at time.Time) error {
	updates, _ := now["updates"].(map[string]any)
	waiting, ok := updates["waiting"].(map[string]any)
	if !ok {
		return nil
	}
	ids, kinds := []string{}, []string{}
	for _, id := range slices.Sorted(maps.Keys(waiting)) {
		u, isObject := waiting[id].(map[string]any)
		if !isObject || len(id) > 100 || len(ids) == MaxWaits {
			continue
		}
		kind, _ := u["kind"].(string)
		if !slices.Contains(UpdateKinds, kind) {
			kind = "other"
		}
		ids, kinds = append(ids, id), append(kinds, kind)
	}
	if _, err := tx.Exec(ctx, `
		WITH before AS (SELECT kind, min(first_seen) AS since FROM update_waits WHERE computer_id = $1 GROUP BY kind)
		INSERT INTO update_waits (computer_id, company_id, update_id, kind, first_seen)
		SELECT $1, $2, u.id, u.kind, coalesce(b.since, $5) FROM unnest($3::text[], $4::text[]) AS u(id, kind) LEFT JOIN before b ON b.kind = u.kind
		ON CONFLICT (computer_id, update_id) DO UPDATE SET kind = EXCLUDED.kind WHERE update_waits.kind IS DISTINCT FROM EXCLUDED.kind`,
		c.ID, c.Company, ids, kinds, at); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM update_waits WHERE computer_id = $1 AND update_id <> ALL($2)`, c.ID, ids)
	return err
}

// MaxWaits is the most updates waiting kept of a computer (the payload gives at most 100).
const MaxWaits = 200

// restore puts what was under path in old under it in now, making the objects on the way (none: nothing done, false).
func restore(old, now map[string]any, path []string) bool {
	v, ok := any(old), true
	for _, k := range path {
		m, isMap := v.(map[string]any)
		if !isMap {
			return false
		}
		if v, ok = m[k]; !ok {
			return false
		}
	}
	for _, k := range path[:len(path)-1] {
		next, isMap := now[k].(map[string]any)
		if !isMap {
			next = map[string]any{}
			now[k] = next
		}
		now = next
	}
	now[path[len(path)-1]] = v
	return true
}

// MostChanges is how many of a computer's newest changes Of gives.
const MostChanges = 300

// Of is a computer's newest report (nil when it gave none yet), its newest changes, and when each value last
// changed (by its path, joined with NUL), for a member of its company.
func Of(ctx context.Context, s *store.Store, accountID, companyID, computerID string) (*Report, []Change, map[string]time.Time, error) {
	var r *Report
	var changes []Change
	since := map[string]time.Time{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if role, err := chains.Role(ctx, tx, accountID, companyID); err != nil {
			return err
		} else if role == "" {
			return ErrNotMember
		}
		var inv, now, errs []byte
		var said *time.Time
		var got Report
		err := tx.QueryRow(ctx, `SELECT first_at, reported_at, said_at, inventory, now, errors FROM inventories
		                         WHERE computer_id = $1 AND company_id = $2`, computerID, companyID).
			Scan(&got.FirstAt, &got.ReportedAt, &said, &inv, &now, &errs)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if said != nil {
			got.SaidAt = *said
		}
		for _, x := range []struct {
			raw []byte
			to  any
		}{{inv, &got.Inventory}, {now, &got.Now}, {errs, &got.Errors}} {
			if err := json.Unmarshal(x.raw, x.to); err != nil {
				return err
			}
		}
		r = &got
		rows, err := tx.Query(ctx, `SELECT at, path, kind, old, new FROM inventory_changes WHERE computer_id = $1 AND company_id = $2
		                            ORDER BY at DESC, id DESC LIMIT `+strconv.Itoa(MostChanges), computerID, companyID)
		if err != nil {
			return err
		}
		changes, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Change, error) {
			var ch Change
			var o, n []byte
			if err := row.Scan(&ch.At, &ch.Path, &ch.Kind, &o, &n); err != nil {
				return ch, err
			}
			for _, x := range []struct {
				raw []byte
				to  *any
			}{{o, &ch.Old}, {n, &ch.New}} {
				if x.raw != nil {
					if err := json.Unmarshal(x.raw, x.to); err != nil {
						return ch, err
					}
				}
			}
			return ch, nil
		})
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT path, max(at) FROM inventory_changes WHERE computer_id = $1 AND company_id = $2 GROUP BY path`,
			computerID, companyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p []string
			var at time.Time
			if err := rows.Scan(&p, &at); err != nil {
				return err
			}
			since[key(p)] = at
		}
		return rows.Err()
	})
	return r, changes, since, err
}

// Since is when the value under the path last changed, as far as known, from Of's map: its last change, the last
// report of too many changes to keep each (any value may have changed then), or the first report.
func Since(since map[string]time.Time, r *Report, path []string) time.Time {
	t := r.FirstAt
	for _, k := range []string{"", key(path)} { // "": the changes too many to keep each (their path empty)
		if c, ok := since[k]; ok && c.After(t) {
			t = c
		}
	}
	return t
}

// Wait is an update waiting on a computer: its id, kind, and since when it (or its kind's before it) has waited.
type Wait struct {
	Computer  string
	Update    string
	Kind      string
	FirstSeen time.Time
}

// Waits are the company's updates waiting, of a kind ("" all), for one of its members, by computer and first seen.
func Waits(ctx context.Context, s *store.Store, accountID, companyID, kind string) ([]Wait, error) {
	var out []Wait
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if r, err := chains.Role(ctx, tx, accountID, companyID); err != nil {
			return err
		} else if r == "" {
			return ErrNotMember
		}
		rows, err := tx.Query(ctx, `SELECT computer_id, update_id, kind, first_seen FROM update_waits
		                            WHERE company_id = $1 AND ($2 = '' OR kind = $2) ORDER BY computer_id, first_seen, update_id`, companyID, kind)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Wait])
		return err
	})
	return out, err
}
