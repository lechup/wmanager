package agentproto

import (
	"fmt"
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
)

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
// overwritten in a circle) while it was off, between the last record read and the oldest the log still has.
type LostEvents struct {
	Log  string `json:"log"`
	From int64  `json:"from"` // the first record not read
	To   int64  `json:"to"`   // the last record lost
}

// The logs events are read from.
var EventLogs = []string{"Security", "System", "Microsoft-Windows-Partition/Diagnostic"}

// Limits of what a computer gives.
const (
	MaxEventsBatch = 500 // events in one send
	MaxEventField  = 512 // characters of a field
	MaxEventsHour  = 600 // events a computer gives in an hour: the rest counted by kind (dropped)
	MaxEventsAhead = 10 * time.Minute
)

// CheckEvent checks an event's form: a known kind from its log, a record, a time not far ahead of now, and its
// kind's fields only, each one line of at most MaxEventField characters.
func CheckEvent(e SecurityEvent, now time.Time) error {
	fields, ok := EventFields[e.Kind]
	if !ok {
		return fmt.Errorf("the kind %.40q", e.Kind)
	}
	if !knownLog(e.Log) || e.ID <= 0 || e.Record <= 0 {
		return fmt.Errorf("%s: its log, id or record", e.Kind)
	}
	if e.At.IsZero() || e.At.After(now.Add(MaxEventsAhead)) {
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
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
		}) {
			return fmt.Errorf("%s: the field %s isn't one line of at most %d characters", e.Kind, k, MaxEventField)
		}
	}
	return nil
}

func knownLog(log string) bool {
	for _, l := range EventLogs {
		if l == log {
			return true
		}
	}
	return false
}
