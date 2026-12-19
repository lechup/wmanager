package inventory

import (
	"context"
	"encoding/json/v2"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/store"
)

// Row is a computer as the company's list shows it: the values its newest report gives, as they are (any may be
// missing: a computer's report is its own words).
type Row struct {
	Computer, Name string
	ReportedAt     time.Time // zero: no report yet
	System         map[string]any
	BitLocker      map[string]any // by drive: {protection, status, ...}
	KeysHeld       []string       // the ids of the recovery keys the server holds of it (v1.2, requirement 27)
	Security       map[string]any
	Defender       map[string]any
	Admins         []string
	LastUser       string
	Programs       []Program       // those the filter's program names, when it names one (a user's: "<profile> › <name>")
	Health         []Issue         // what its newest report says is wrong (requirement 37)
	Updates        []WaitingUpdate // the Windows updates waiting (requirement 15), those wmanager installs first
	UpdatesKnown   bool            // the report tells them (a payload of v1.0's, or a search that failed, doesn't)
	// BIOS is its BIOS (v1.4, requirement 33: maker, version, date, chassis); Firmware the BIOS its maker's catalog
	// lists for it (FirmwareOf: nil none)
	BIOS     map[string]any
	Firmware *agentproto.Firmware
}

// Program is a program a row has, with its version ("" for none).
type Program struct{ Name, Version string }

// Filter chooses the rows of the list. Each set part narrows it; a computer without a report is shown only when
// none is set.
type Filter struct {
	Program string // a program whose name contains this (case aside), the computer's or a user's
	Older   string // and whose version is older than this (both from their first digit: v1.2 is 1.2; none without one)
	// BitLockerOff: a drive without BitLocker's protection on (or none reported)
	BitLockerOff bool
	// KeyMissing: a recovery key the inventory names that the server doesn't hold, or a drive with BitLocker's
	// protection on that names none (v1.2, requirement 27)
	KeyMissing bool
	// Unhealthy: a computer whose newest report says something is wrong (HealthOf)
	Unhealthy bool
	// Updates: a computer with Windows updates waiting that wmanager installs
	Updates bool
	// Firmware: a computer with firmware to update, a newer BIOS its maker's catalog lists or firmware Windows Update
	// offers (FirmwareWaiting; v1.4, part 33b)
	Firmware bool
	// Model: a computer whose maker and model (ModelOf) contain this (case aside), so that a BIOS update can be signed
	// for every computer of one model at once
	Model string
	// Admins: the local administrators allowed; a computer with another is shown. A name with \ is the account
	// itself, one without any account of that name (e.g. Administrator, whatever the computer's name).
	Admins []string
}

// Set says whether the filter narrows the list.
func (f Filter) Set() bool {
	return f.Program != "" || f.BitLockerOff || f.KeyMissing || f.Unhealthy || f.Updates || f.Firmware || f.Model != "" ||
		len(f.Admins) > 0
}

// List is the company's computers with their newest reports, those the filter chooses, for a member; and how many
// computers it has. Now is when the certificates' expiry is compared with.
func List(ctx context.Context, s *store.Store, accountID, companyID string, f Filter, now time.Time) ([]Row, int, error) {
	var out []Row
	total := 0
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if role, err := chains.Role(ctx, tx, accountID, companyID); err != nil {
			return err
		} else if role == "" {
			return ErrNotMember
		}
		// Only the parts shown, and of the programs only those named: a report is a computer's own words, so none
		// of its parts is taken to be of the kind it should be
		rows, err := tx.Query(ctx, `
			SELECT c.id, c.name, i.reported_at, i.inventory->'system', i.inventory->'bitlocker', i.inventory->'security',
			       i.inventory->'defender', i.inventory->'local_admins', i.inventory->'last_user',
			       i.inventory->'physical_disks', i.now->'physical_disks', i.now->'battery', i.inventory->'activation',
			       i.inventory->'certificates', i.now->'updates', i.inventory->'bios', i.now->'firmware',
			       CASE WHEN $2 <> '' AND i.inventory IS NOT NULL THEN
			         (SELECT jsonb_object_agg(x.name, x.version) FROM (
			            SELECT p.key AS name, p.value->'version' AS version
			            FROM jsonb_each(CASE WHEN jsonb_typeof(i.inventory->'programs') = 'object' THEN i.inventory->'programs' ELSE '{}' END) p
			            WHERE strpos(lower(p.key), lower($2)) > 0
			            UNION ALL
			            SELECT u.key || ' › ' || p.key, p.value->'version'
			            FROM jsonb_each(CASE WHEN jsonb_typeof(i.inventory->'user_programs') = 'object' THEN i.inventory->'user_programs' ELSE '{}' END) u,
			                 jsonb_each(CASE WHEN jsonb_typeof(u.value) = 'object' THEN u.value ELSE '{}' END) p
			            WHERE strpos(lower(p.key), lower($2)) > 0) x) END,
			       ARRAY(SELECT k.protector FROM bitlocker_keys k WHERE k.computer_id = c.id AND k.company_id = c.company_id)
			FROM computers c LEFT JOIN inventories i ON i.computer_id = c.id AND i.company_id = c.company_id
			WHERE c.company_id = $1 ORDER BY c.name, c.id`, companyID, f.Program)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			total++
			var r Row
			var at *time.Time
			var sys, bl, sec, def, admins, last, progs, pd, pdNow, bat, act, certs, upd, bios, fw []byte
			if err := rows.Scan(&r.Computer, &r.Name, &at, &sys, &bl, &sec, &def, &admins, &last, &pd, &pdNow, &bat, &act, &certs,
				&upd, &bios, &fw, &progs, &r.KeysHeld); err != nil {
				return err
			}
			r.Health = HealthOf(map[string]any{"physical_disks": object(pd), "activation": object(act), "certificates": object(certs)},
				map[string]any{"physical_disks": object(pdNow), "battery": object(bat)}, now)
			r.Updates, _, r.UpdatesKnown = UpdatesOf(map[string]any{"updates": object(upd)})
			r.BIOS, r.Firmware = object(bios), FirmwareOf(map[string]any{"firmware": object(fw)})
			if at != nil {
				r.ReportedAt = *at
			}
			r.System, r.BitLocker, r.Security, r.Defender = object(sys), object(bl), object(sec), object(def)
			for _, a := range list(admins) {
				if s, ok := a.(string); ok {
					r.Admins = append(r.Admins, s)
				}
			}
			var lu any
			if json.Unmarshal(last, &lu) == nil {
				r.LastUser, _ = lu.(string)
			}
			for name, v := range object(progs) {
				version, _ := v.(string)
				if n, ok := v.(float64); ok { // a version given as a number
					version = strconv.FormatFloat(n, 'f', -1, 64)
				}
				r.Programs = append(r.Programs, Program{name, version})
			}
			slices.SortFunc(r.Programs, func(a, b Program) int { return strings.Compare(a.Name, b.Name) })
			if f.choose(&r) {
				out = append(out, r)
			}
		}
		return rows.Err()
	})
	return out, total, err
}

func object(raw []byte) map[string]any {
	var m map[string]any
	if raw == nil || json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

func list(raw []byte) []any {
	var l []any
	if raw == nil || json.Unmarshal(raw, &l) != nil {
		return nil
	}
	return l
}

// choose says whether the row is in the list, and keeps of its programs those the filter chooses.
func (f Filter) choose(r *Row) bool {
	if !f.Set() {
		return true
	}
	if r.ReportedAt.IsZero() {
		return false
	}
	if f.Program != "" {
		if older := fromDigit(f.Older); older != "" {
			r.Programs = slices.DeleteFunc(r.Programs, func(p Program) bool {
				v := fromDigit(p.Version)
				return v == "" || CompareVersions(v, older) >= 0
			})
		}
		if len(r.Programs) == 0 {
			return false
		}
	}
	if f.BitLockerOff {
		off := len(r.BitLocker) == 0
		for _, v := range r.BitLocker {
			if d, ok := v.(map[string]any); !ok || d["protection"] != "on" {
				off = true
			}
		}
		if !off {
			return false
		}
	}
	if f.KeyMissing && !KeyMissing(r.BitLocker, r.KeysHeld) {
		return false
	}
	if len(f.Admins) > 0 && len(f.Strangers(r.Admins)) == 0 {
		return false
	}
	if f.Unhealthy && len(r.Health) == 0 {
		return false
	}
	if f.Updates && Wanted(r.Updates) == 0 {
		return false
	}
	if f.Firmware && !FirmwareWaiting(r.Firmware, r.Updates) {
		return false
	}
	if f.Model != "" && !strings.Contains(strings.ToLower(ModelOf(r.System)), strings.ToLower(f.Model)) {
		return false
	}
	return true
}

// Strangers are the administrators of admins the filter doesn't allow.
func (f Filter) Strangers(admins []string) []string {
	var out []string
	for _, a := range admins {
		name := a[strings.LastIndex(a, `\`)+1:]
		if !slices.ContainsFunc(f.Admins, func(ok string) bool {
			if strings.Contains(ok, `\`) {
				return strings.EqualFold(ok, a)
			}
			return strings.EqualFold(ok, name)
		}) {
			out = append(out, a)
		}
	}
	return out
}

var versionPart = regexp.MustCompile(`\d+|[^\d.]+`)

// fromDigit is a version from its first digit ("v1.2", "Version 1.2": "1.2"); "" for one without a digit, which
// is older than none (Filter.Older: no version given).
func fromDigit(v string) string {
	if i := strings.IndexAny(v, "0123456789"); i >= 0 {
		return v[i:]
	}
	return ""
}

// CompareVersions compares two versions as the payload does (lib\Inventory.ps1 Compare-WmVersion): by their
// numbers, part by part (1.10 is above 1.9), text after them as text. -1, 0 or 1.
func CompareVersions(a, b string) int {
	pa, pb := versionPart.FindAllString(a, -1), versionPart.FindAllString(b, -1)
	for i := 0; i < max(len(pa), len(pb)); i++ {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		x, y := pa[i], pb[i]
		var c int
		nx, okx := new(big.Int).SetString(x, 10)
		ny, oky := new(big.Int).SetString(y, 10)
		if okx && oky {
			c = nx.Cmp(ny)
		} else {
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return max(-1, min(1, c))
		}
	}
	return 0
}
