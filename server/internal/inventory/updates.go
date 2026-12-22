package inventory

import (
	"slices"
	"strconv"
	"strings"
)

// UpdateKinds are the kinds the payload gives an update (another is "other"): firmware is a driver that is one (its
// class Firmware, or naming firmware), which the scheduled update never installs (v1.4, part 33a; a device's comes
// only with a BIOS update from its maker, part 33d-2b).
var UpdateKinds = []string{
	"security", "critical", "rollup", "definition", "update", "driver", "firmware", "feature", "upgrade", "other",
}

// WaitingUpdate is a Windows update a computer's newest report says is waiting (v1.1, requirement 15; the payload's
// lib\WindowsUpdate.ps1): its KB ("" for none), title, kind (security, critical, rollup, definition, update, driver,
// firmware, feature, upgrade, other), size in MB (nil when unknown), whether Windows offers it as optional, and whether
// wmanager installs it.
type WaitingUpdate struct {
	KB, Title, Kind  string
	SizeMB           *float64
	Optional, Wanted bool
}

// UpdatesOf is the waiting updates of a report's "now" part, those wmanager installs first, when Windows last
// searched ("" when it doesn't say), and whether the report tells at all (known: false for a payload of v1.0, or a
// search that failed: unknown, not none). The values are the computer's own words: one of another kind is left out.
func UpdatesOf(now map[string]any) (waiting []WaitingUpdate, lastSearch string, known bool) {
	u, _ := now["updates"].(map[string]any)
	lastSearch, _ = u["last_search"].(string)
	byID, known := u["waiting"].(map[string]any) // by Windows Update's id
	for _, v := range byID {
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		w := WaitingUpdate{}
		w.KB, _ = m["kb"].(string)
		w.Title, _ = m["title"].(string)
		w.Kind, _ = m["kind"].(string)
		if !slices.Contains(UpdateKinds, w.Kind) {
			w.Kind = "other"
		}
		if s, ok := m["size_mb"].(float64); ok {
			w.SizeMB = &s
		}
		w.Optional, _ = m["optional"].(bool)
		w.Wanted, _ = m["wanted"].(bool)
		if w.Title == "" {
			continue
		}
		waiting = append(waiting, w)
	}
	slices.SortStableFunc(waiting, func(a, b WaitingUpdate) int {
		if a.Wanted != b.Wanted {
			if a.Wanted {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.Title, b.Title); c != 0 {
			return c
		}
		return strings.Compare(a.KB, b.KB)
	})
	return waiting, lastSearch, known
}

// Size is the update's size in MB as shown ("" unknown).
func (u WaitingUpdate) Size() string {
	if u.SizeMB == nil {
		return ""
	}
	return strconv.FormatFloat(*u.SizeMB, 'f', -1, 64)
}

// Wanted is how many of the updates wmanager installs.
func Wanted(us []WaitingUpdate) int {
	n := 0
	for _, u := range us {
		if u.Wanted {
			n++
		}
	}
	return n
}
