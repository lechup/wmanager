package winagent

import (
	_ "embed"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"strconv"
	"strings"
	"time"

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
