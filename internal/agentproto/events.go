package agentproto

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Security events (v1.2, requirement 29; decided 2026-12-05, docs/v1.2.md "29 Security events"): the agent reads
// them from Windows' event logs (trial 26) and gives them to the server, only the fields named here, each kind's.
// Reporting needs no signature: the computer only tells.

// The kinds of security events, and the fields each gives (no other is taken).
const (
	EventAdmins       = "admins"        // Security 4732, 4733 of the local Administrators (S-1-5-32-544)
	EventSignInFailed = "signin_failed" // Security 4625, Windows Hello's PIN too
	EventService      = "service"       // System 7045, a new service
	EventUSB          = "usb"           // Microsoft-Windows-Partition/Diagnostic 1006 of the bus USB
	EventLogCleared   = "log_cleared"   // Security 1102 (the Security log), System 104 (another), the event log service's
	EventThreat       = "threat"        // Defender's 1116 (a threat found) and 1117 (an action taken), v1.3 (trial 31)
	EventRefused      = "refused"       // the agent's own: a signed statement it refused (v1.3), in AgentLog
)

// AgentLog is the agent's own log of its refusals (EventRefused): its records numbered by the agent, its one id 1.
const AgentLog = "wmanager"

// DefenderLog is Defender's log, of its detections (EventThreat).
const DefenderLog = "Microsoft-Windows-Windows Defender/Operational"

// EventFields are the fields each kind gives: an event with another is refused.
var EventFields = map[string][]string{
	// action: added or removed; member: the account (resolved from its SID, or the SID), member_sid; by: who did it
	EventAdmins: {"action", "member", "member_sid", "by"},
	// account (masked when it is no account the computer knows: a password typed there by mistake), logon_type
	// (2 at the screen, 3 over the network...), status and sub_status (the reason's code), address, process
	EventSignInFailed: {"account", "logon_type", "status", "sub_status", "address", "process"},
	// name, program, account
	EventService: {"name", "program", "account"},
	// maker, model, serial, size (bytes; 0: taken out), device (USB\VID_...&PID_...\serial)
	EventUSB: {"maker", "model", "serial", "size", "device"},
	// log: the log cleared; by: who cleared it
	EventLogCleared: {"log", "by"},
	// threat: its name (Virus:DOS/EICAR_Test_File) and threat_id; severity, category, source, action and status:
	// Defender's ids (its names are Windows' language: the server names them); process, user (who ran it), path
	// (file:_C:\...); detection: the id 1116 and its 1117 share; error: the action's (0x00000000)
	EventThreat: {"threat", "threat_id", "severity", "category", "source", "process", "user", "path", "action", "status", "detection", "error"},
	// what: admins (a list), state, mark (a lost computer's), job, stop; why: the agent's reason; statement: its
	// SHA-256; signer: its key's id
	EventRefused: {"what", "why", "statement", "signer"},
}

// EventSource is a log and the ids of a kind's events there.
type EventSource struct {
	Log string
	IDs []int
}

// EventSources are each kind's logs and event ids: an event of a kind names one of them.
var EventSources = map[string][]EventSource{
	EventAdmins:       {{"Security", []int{4732, 4733}}},
	EventSignInFailed: {{"Security", []int{4625}}},
	EventService:      {{"System", []int{7045}}},
	EventUSB:          {{"Microsoft-Windows-Partition/Diagnostic", []int{1006}}},
	EventLogCleared:   {{"Security", []int{1102}}, {"System", []int{104}}},
	EventThreat:       {{DefenderLog, []int{1116, 1117}}},
	EventRefused:      {{AgentLog, []int{1}}},
}

// SecurityEvent is a security event as a computer gives it: its kind, Windows' time of it, its log, its id there and
// its record's number (the bookmark: a record given again is the same event), and its kind's fields.
type SecurityEvent struct {
	Kind   string            `json:"kind"`
	At     time.Time         `json:"at"`
	Log    string            `json:"log"`
	ID     int               `json:"id"`
	Record int64             `json:"record"`
	Fields map[string]string `json:"fields"`
}

// LostEvents is a stretch of a log the computer couldn't read: its records rolled over (the Security log is 20 MB,
// overwritten in a circle) while it was off, or cleared (Windows keeps numbering its records), between the last record
// read and the oldest the log still has; or the log made anew (its file removed: an attacker's step, too), its records
// numbered from 1, from the last record read to its epoch's end (Renumbered).
type LostEvents struct {
	Log  string `json:"log"`
	From int64  `json:"from"` // the first record not read
	To   int64  `json:"to"`   // the last record lost
}

// A log made anew numbers its records from 1: the computer gives the records of each numbering (its epoch) past the
// last's, epoch<<EpochShift + the record's number (Windows' stay far below 2^40), so the server doesn't take them for
// ones it has.
const EpochShift = 40

// RecordOf is a log's record of an epoch as the computer gives it.
func RecordOf(epoch, record int64) int64 { return epoch<<EpochShift + record }

// Renumbered says whether a stretch lost is a log made anew: it runs to its epoch's end.
func (l LostEvents) Renumbered() bool { return l.To&(1<<EpochShift-1) == 1<<EpochShift-1 }

// The logs events are read from.
var EventLogs = []string{"Security", "System", "Microsoft-Windows-Partition/Diagnostic", DefenderLog}

// Limits of what a computer gives.
const (
	MaxEventsBatch  = 500 // events in one send
	MaxEventField   = 256 // characters of a field
	MaxEventsHour   = 600 // events a computer gives in an hour: the rest counted by kind (dropped)
	MaxEventsAhead  = 10 * time.Minute
	MaxEventsBehind = 365 * 24 * time.Hour // as long as the server keeps them
	MaxRecord       = 1 << 62
)

// CheckEvent checks an event's form: a known kind, from its log with one of its ids, a record, a time within the
// last year and not far ahead of now, and its kind's fields only, each one line of at most MaxEventField characters.
func CheckEvent(e SecurityEvent, now time.Time) error {
	fields, ok := EventFields[e.Kind]
	if !ok {
		return fmt.Errorf("the kind %.40q", e.Kind)
	}
	if !slices.ContainsFunc(EventSources[e.Kind], func(s EventSource) bool { return s.Log == e.Log && slices.Contains(s.IDs, e.ID) }) ||
		e.Record <= 0 || e.Record > MaxRecord {
		return fmt.Errorf("%s: its log, id or record", e.Kind)
	}
	if e.At.Before(now.Add(-MaxEventsBehind)) || e.At.After(now.Add(MaxEventsAhead)) {
		return fmt.Errorf("%s: its time %s", e.Kind, e.At.UTC().Format(time.RFC3339))
	}
	for k, v := range e.Fields {
		known := false
		for _, f := range fields {
			known = known || f == k
		}
		if !known {
			return fmt.Errorf("%s: the field %.40q", e.Kind, k)
		}
		if !utf8.ValidString(v) || utf8.RuneCountInString(v) > MaxEventField || strings.ContainsFunc(v, func(r rune) bool {
			return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
		}) {
			return fmt.Errorf("%s: the field %s isn't one line of at most %d characters", e.Kind, k, MaxEventField)
		}
	}
	return nil
}

// CheckLost checks a stretch of a log lost: one of the logs, its records within MaxRecord.
func CheckLost(l LostEvents) error {
	if !slices.Contains(EventLogs, l.Log) || l.From <= 0 || l.To < l.From || l.To > MaxRecord {
		return fmt.Errorf("a stretch of %.60q lost", l.Log)
	}
	return nil
}
