package activity

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode"
)

// MaxLocalState is the most of Edge's Local State file the helper reads.
const MaxLocalState = 16 << 20

// EdgeProfiles gives the names of the account's Edge profiles, from Edge's Local State (%LOCALAPPDATA%\Microsoft\Edge\
// User Data\Local State, its profile.info_cache): the names Edge puts in its windows' titles, which PageOf takes off a
// page's title. A name too long or with control characters isn't one; a file that isn't Local State gives none (then
// PageOf takes off whatever name it is).
func EdgeProfiles(localState []byte) []string {
	var ls struct {
		Profile struct {
			InfoCache map[string]struct {
				Name string `json:"name"`
			} `json:"info_cache"`
		} `json:"profile"`
	}
	if len(localState) > MaxLocalState || json.Unmarshal(localState, &ls) != nil {
		return nil
	}
	var names []string
	for _, p := range ls.Profile.InfoCache {
		n := strings.TrimSpace(p.Name)
		if n != "" && len([]rune(n)) <= MaxTitle && !strings.ContainsFunc(n, unicode.IsControl) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}
