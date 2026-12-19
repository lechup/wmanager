package agent

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
)

// The inventory (requirement 12, docs/agent.md "The inventory"): the payload writes the computer's report once a
// day (state\inventory.json, whole), and at once when an employee's account changed (v1.3, requirement 31); the
// agent gives each new one to the server. One the server will never take (400) isn't given again; on anything else it
// is, the next round. One the server didn't keep, given sooner than it takes them (once an hour), is given again once
// InventoryRetry later, unless a newer one comes first: a change read at once isn't lost for a day.
//
// The public keys of the computer's WireGuard tunnels in it (v1.1, requirement 40; decided 2026-12-03) are given
// apart, whatever became of the report, each signed with the computer's key and the time: when they differ from
// those given last, and again at least once in agentproto.WireGuardResign. An administrator adds them on the
// company's VPN server from wmanager-sign, which checks the signatures and takes none signed more than 7 days ago,
// so a hacked server can't put a key of its own in a computer's place, nor long pass off one the computer had before.

// InventoryRetry is how long after a report the server didn't keep it is given again: past the server's hour.
const InventoryRetry = 61 * time.Minute

// maxReport is the largest report given: the server takes no larger.
const maxReport = agentproto.MaxInventory

// maxKeysRead is the largest report read for its WireGuard keys: far above any the payload writes.
const maxKeysRead = 16 << 20

func (a *Agent) shipInventory(ctx context.Context) {
	a.shipReport(ctx)
	a.shipWireGuard(ctx)
}

func (a *Agent) shipReport(ctx context.Context) {
	if a.Inventory == "" {
		return
	}
	info, err := os.Lstat(a.Inventory) // a file of its own: not a link the agent would read through
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	if info.ModTime().Equal(a.reported) {
		return
	}
	if info.ModTime().Equal(a.notKept) && a.now().Before(a.retryAt) {
		return
	}
	if info.Size() > maxReport {
		a.reported = info.ModTime()
		a.Log.Warn("the inventory is larger than the server takes; not given", "bytes", info.Size())
		return
	}
	b, err := os.ReadFile(a.Inventory)
	if err != nil {
		return
	}
	if !info.ModTime().Equal(a.mergedAt) { // the adapters read once for each report written, not each round it waits
		a.merged, a.mergedAt = a.withNow(b), info.ModTime()
	}
	if len(a.merged) <= maxReport {
		b = a.merged
	}
	switch kept, err := a.Client.SendInventory(ctx, b); {
	case err == nil && !kept && !info.ModTime().Equal(a.notKept):
		a.notKept, a.retryAt = info.ModTime(), a.now().Add(InventoryRetry)
	case err == nil: // kept, or not kept a second time: the same as the server has
		a.reported = info.ModTime()
	case client.Status(err) == http.StatusBadRequest || client.Status(err) == http.StatusRequestEntityTooLarge:
		a.reported = info.ModTime()
		a.Log.Warn("an inventory the server won't take; not given again", "why", err.Error())
	}
	if a.reported.Equal(info.ModTime()) {
		a.merged, a.mergedAt = nil, time.Time{}
	}
}

// withNow is the report with what the agent reads itself (the payload doesn't): the computer's network adapters read
// now in its now.adapters, by their MAC address (v1.4), or, when they couldn't be read, their error in
// errors.adapters, which the panel shows (now is kept only as last given: none then); what its maker's catalog
// listed in now.firmware, the last reading's error in errors.firmware (v1.4, part 33a). A report that isn't a JSON
// object of objects goes as the payload wrote it.
func (a *Agent) withNow(report []byte) []byte {
	firmware := a.firmwareNow()
	if a.ReadAdapters == nil && firmware == nil {
		return report
	}
	var r map[string]jsontext.Value
	if json.Unmarshal(report, &r) != nil || r == nil {
		return report
	}
	sections := map[string]map[string]any{"now": {}, "errors": {}}
	if a.ReadAdapters != nil {
		if adapters, err := a.ReadAdapters(); err != nil {
			a.Log.Warn("the network adapters not read", "err", err)
			sections["errors"]["adapters"] = err.Error()
		} else {
			sections["now"]["adapters"] = adapters
		}
	}
	if firmware != nil {
		if firmware.Found != nil {
			sections["now"]["firmware"] = firmware.Found
		}
		if firmware.Failed != "" {
			sections["errors"]["firmware"] = firmware.Failed
		}
	}
	for _, section := range []string{"now", "errors"} {
		if len(sections[section]) == 0 {
			continue
		}
		var m map[string]jsontext.Value
		if raw, ok := r[section]; ok && json.Unmarshal(raw, &m) != nil {
			return report
		}
		if m == nil {
			m = map[string]jsontext.Value{}
		}
		for key, value := range sections[section] {
			b, err := json.Marshal(value, json.Deterministic(true))
			if err != nil {
				return report
			}
			m[key] = b
		}
		b, err := json.Marshal(m, json.Deterministic(true))
		if err != nil {
			return report
		}
		r[section] = b
	}
	out, err := json.Marshal(r, json.Deterministic(true))
	if err != nil {
		return report
	}
	return out
}

// wireGuardOf is the keys of the computer's WireGuard tunnels a report has, by tunnel (one that isn't a tunnel's
// name and a key is left out), and whether it has them: not when the payload couldn't read them (the section in its
// errors), which isn't their going.
func wireGuardOf(report []byte) (map[string]string, bool) {
	var r struct {
		Inventory struct {
			WireGuard map[string]any `json:"wireguard"`
		} `json:"inventory"`
		Errors map[string]any `json:"errors"`
	}
	if json.Unmarshal(report, &r) != nil {
		return nil, false
	}
	if _, ok := r.Errors["wireguard"]; ok {
		return nil, false
	}
	keys := map[string]string{}
	seen := map[string]bool{}
	for _, tunnel := range slices.Sorted(maps.Keys(r.Inventory.WireGuard)) {
		k, _ := r.Inventory.WireGuard[tunnel].(string)
		if len(keys) == agentproto.MaxWireGuardKeys || seen[strings.ToLower(tunnel)] ||
			!agentproto.ValidTunnel(tunnel) || !agentproto.ValidWireGuardKey(k) {
			continue
		}
		seen[strings.ToLower(tunnel)] = true
		keys[tunnel] = k
	}
	return keys, true
}

// readWireGuard takes the keys of the report the payload wrote last, when it wrote another since they were read.
func (a *Agent) readWireGuard() {
	if a.Inventory == "" {
		return
	}
	info, err := os.Lstat(a.Inventory) // a file of its own: not a link the agent would read through
	if err != nil || !info.Mode().IsRegular() || info.ModTime().Equal(a.wireguardRead) {
		return
	}
	f, err := os.Open(a.Inventory)
	if err != nil {
		return
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKeysRead+1))
	if err != nil {
		return
	}
	a.wireguardRead = info.ModTime()
	if len(b) > maxKeysRead {
		a.Log.Warn("the inventory is too large to read its WireGuard keys", "bytes", info.Size())
		return
	}
	if keys, ok := wireGuardOf(b); ok {
		a.wireguard = keys
	}
}

// shipWireGuard gives the server the keys of the newest report, signed now, when they aren't those given last (the
// first time after the agent starts, always: one removed meanwhile goes) or were given agentproto.WireGuardResign
// ago. A set the server will never take (400) isn't given again until then; on anything else it is, the next round.
func (a *Agent) shipWireGuard(ctx context.Context) {
	a.readWireGuard()
	now := a.now()
	if a.wireguard == nil || a.wireguardGiven != nil && maps.Equal(a.wireguard, a.wireguardGiven) &&
		now.Sub(a.wireguardAt) < agentproto.WireGuardResign && !now.Before(a.wireguardAt) {
		return
	}
	keys := make([]agentproto.WireGuardKey, 0, len(a.wireguard))
	for _, tunnel := range slices.Sorted(maps.Keys(a.wireguard)) {
		k, err := a.Client.SignWireGuardKey(tunnel, a.wireguard[tunnel], now)
		if err != nil {
			a.Log.Warn("the WireGuard keys couldn't be signed", "err", err)
			return
		}
		keys = append(keys, k)
	}
	switch err := a.Client.SendWireGuardKeys(ctx, keys); {
	case err == nil:
		a.wireguardGiven, a.wireguardAt = a.wireguard, now
	case client.Status(err) == http.StatusBadRequest || client.Status(err) == http.StatusRequestEntityTooLarge:
		a.wireguardGiven, a.wireguardAt = a.wireguard, now
		a.Log.Warn("WireGuard keys the server won't take; not given again for a while", "why", err.Error())
	}
}
