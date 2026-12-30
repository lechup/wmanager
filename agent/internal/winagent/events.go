package winagent

import (
	_ "embed"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lechup/wmanager/agent/internal/activity"
	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/internal/agentproto"
)

// The security events' reading (v1.2, requirement 29): events.ps1, built in, run by Windows PowerShell as SYSTEM
// (the Security log is the administrators' only), its bookmarks and limit put in as data.

//go:embed events.ps1
var eventsScript string

// eventsCommand is the read with the bookmarks given (base64 of their JSON) and the most events to read: the built-in
// script, its call, its answer as JSON.
func eventsCommand(bookmarks map[string]int64, max int) (string, error) {
	b, err := json.Marshal(bookmarks)
	if err != nil {
		return "", err
	}
	return "$ErrorActionPreference = 'Stop'\r\n$ProgressPreference = 'SilentlyContinue'\r\n" +
		"[Console]::OutputEncoding = [Text.Encoding]::UTF8\r\n" + strings.TrimPrefix(eventsScript, "\ufeff") +
		"\r\n$in = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString(b) +
		"')) | ConvertFrom-Json\r\n[Console]::Out.Write((ConvertTo-Json -InputObject (Read-WmSecurityEvents -Bookmarks $in -Max " +
		strconv.Itoa(max) + ") -Compress -Depth 5))\r\n", nil
}

// parseEvents reads the script's JSON: its events as the agent gives them, the bookmarks, the stretches lost, the logs
// numbered anew, and the events that couldn't be read by kind (one whose time doesn't read is counted there too: one event
// doesn't stop the read). PowerShell writes one item of a list as the item itself.
func parseEvents(b []byte) (agent.EventsRead, error) {
	var raw struct {
		Events     jsonList[rawEvent]              `json:"events"`
		Bookmarks  map[string]int64                `json:"bookmarks"`
		Lost       jsonList[agentproto.LostEvents] `json:"lost"`
		Renumbered jsonList[string]                `json:"renumbered"`
		Unread     map[string]int                  `json:"unread"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return agent.EventsRead{}, fmt.Errorf("the security events as read: %w", err)
	}
	out := agent.EventsRead{Bookmarks: raw.Bookmarks, Lost: raw.Lost, Renumbered: raw.Renumbered, Unread: raw.Unread}
	if out.Bookmarks == nil {
		out.Bookmarks = map[string]int64{}
	}
	if out.Unread == nil {
		out.Unread = map[string]int{}
	}
	for _, e := range raw.Events {
		at, err := time.Parse(time.RFC3339Nano, e.At)
		if err != nil {
			out.Unread[e.Kind]++
			continue
		}
		out.Events = append(out.Events, agentproto.SecurityEvent{Kind: e.Kind, At: at, Log: e.Log, ID: e.ID, Record: e.Record, Fields: e.Fields})
	}
	return out, nil
}

type rawEvent struct {
	Kind   string            `json:"kind"`
	At     string            `json:"at"`
	Log    string            `json:"log"`
	ID     int               `json:"id"`
	Record int64             `json:"record"`
	Fields map[string]string `json:"fields"`
}

// jsonList is a list PowerShell may write as its one item, or null for none.
type jsonList[T any] []T

func (l *jsonList[T]) UnmarshalJSON(b []byte) error {
	if strings.TrimSpace(string(b)) == "null" {
		*l = nil
		return nil
	}
	if !strings.HasPrefix(strings.TrimSpace(string(b)), "[") {
		var one T
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		*l = []T{one}
		return nil
	}
	var many []T
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*l = many
	return nil
}

// The statistics' own clears of the PrintService log (part 44b-2): the agent clears it after reading its prints,
// where it turned the log on itself, so the documents' names don't stay there; Windows writes each clear in the
// System log (104), which the security events would give as a log cleared. A clear of that log within ownClearSlack
// of one of the agent's own is left out; any other clear of it, and any other log's, stays.
const ownClearSlack = 10 * time.Second

var ownClears struct {
	sync.Mutex
	at []time.Time
}

// noteOwnClears adds clears of the agent's own, those of the last activity.KeepCleared kept. From part 44e the
// service notes those kept (the sources' state, activity.Sources.Cleared) before it reads the security events.
func noteOwnClears(at ...time.Time) {
	ownClears.Lock()
	defer ownClears.Unlock()
	ownClears.at = append(ownClears.at, at...)
	newest := slices.MaxFunc(append([]time.Time{{}}, ownClears.at...), time.Time.Compare)
	ownClears.at = activity.PruneCleared(ownClears.at, newest.Add(-activity.KeepCleared))
}

func ownClearTimes() []time.Time {
	ownClears.Lock()
	defer ownClears.Unlock()
	return slices.Clone(ownClears.at)
}

// dropOwnClears leaves out the security events that are the agent's own clears of the PrintService log.
func dropOwnClears(events []agentproto.SecurityEvent, clears []time.Time) []agentproto.SecurityEvent {
	if len(clears) == 0 {
		return events
	}
	return slices.DeleteFunc(events, func(e agentproto.SecurityEvent) bool {
		if e.Kind != "log_cleared" || e.Log != "System" || e.ID != 104 || e.Fields["log"] != activity.PrintLog {
			return false
		}
		return slices.ContainsFunc(clears, func(c time.Time) bool { d := e.At.Sub(c); return d >= -ownClearSlack && d <= ownClearSlack })
	})
}
