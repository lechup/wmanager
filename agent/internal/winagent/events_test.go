package winagent

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/activity"
	"github.com/lechup/wmanager/internal/agentproto"
)

// The events' read: the built-in script with its call, the bookmarks in as data; its answer read, one item of a list
// as PowerShell writes it, a time not one refusing it.
func TestEventsCommand(t *testing.T) {
	c, err := eventsCommand(map[string]int64{"Security": 1201}, 500)
	if err != nil || strings.HasPrefix(c, "\ufeff") || !strings.Contains(c, "function Read-WmSecurityEvents") ||
		!strings.Contains(c, "Read-WmSecurityEvents -Bookmarks $in -Max 500") ||
		!strings.Contains(c, base64.StdEncoding.EncodeToString([]byte(`{"Security":1201}`))) {
		t.Fatalf("the command: %.300q %v", c, err)
	}
	if n := base64.StdEncoding.EncodedLen(2 * len([]rune(c))); n > 30000 {
		t.Fatalf("the encoded command is %d characters", n)
	}
}

func TestParseEvents(t *testing.T) {
	one := `{"events":{"kind":"signin_failed","at":"2026-12-07T10:00:00.1234567Z","log":"Security","id":4625,"record":1201,` +
		`"fields":{"account":"(not an account)","logon_type":"2"}},"bookmarks":{"Security":1201,"System":88},` +
		`"lost":{"log":"Security","from":100,"to":900}}`
	got, err := parseEvents([]byte(one))
	if err != nil || len(got.Events) != 1 || got.Events[0].Record != 1201 || got.Events[0].Fields["account"] != "(not an account)" ||
		got.Bookmarks["System"] != 88 || len(got.Lost) != 1 || got.Lost[0].To != 900 || got.Events[0].At.Nanosecond() != 123456700 {
		t.Fatalf("one of each: %+v %v", got, err)
	}
	none, err := parseEvents([]byte(`{"events":[],"bookmarks":{},"lost":[]}`))
	if err != nil || len(none.Events) != 0 || none.Bookmarks == nil {
		t.Fatalf("none: %+v %v", none, err)
	}
	bad, err := parseEvents([]byte(`{"events":[{"kind":"usb","at":"yesterday","log":"x","id":1,"record":1}],"renumbered":"Security","unread":{"usb":2}}`))
	if err != nil || len(bad.Events) != 0 || bad.Unread["usb"] != 3 || len(bad.Renumbered) != 1 || bad.Renumbered[0] != "Security" {
		t.Fatalf("a time not one, a log numbered anew: %+v %v", bad, err)
	}
}

// The statistics' own clears of the PrintService log aren't given as a log cleared; another's, or another log's, are
func TestDropOwnClears(t *testing.T) {
	at := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	ev := func(log string, id int, cleared string, when time.Time) agentproto.SecurityEvent {
		return agentproto.SecurityEvent{Kind: "log_cleared", Log: log, ID: id, At: when, Fields: map[string]string{"log": cleared}}
	}
	events := []agentproto.SecurityEvent{
		ev("System", 104, activity.PrintLog, at.Add(2*time.Second)),                                        // the agent's own: left out
		ev("System", 104, activity.PrintLog, at.Add(-2*time.Second)),                                       // its own, Windows' clock a bit behind
		ev("System", 104, activity.PrintLog, at.Add(time.Minute)),                                          // another's, later
		ev("System", 104, activity.PrintLog, at.Add(-time.Minute)),                                         // another's, earlier
		ev("Application", 104, activity.PrintLog, at),                                                      // not Windows' clear's
		ev("System", 105, activity.PrintLog, at),                                                           // another event
		ev("System", 104, "Application", at),                                                               // another log
		ev("Security", 1102, "Security", at),                                                               // the Security log
		{Kind: "usb", Log: "System", ID: 104, At: at, Fields: map[string]string{"log": activity.PrintLog}}, // not a clear
	}
	got := dropOwnClears(slices.Clone(events), []time.Time{at})
	if len(got) != 7 || got[0].At != at.Add(time.Minute) || got[1].At != at.Add(-time.Minute) {
		t.Fatalf("%+v", got)
	}
	if got := dropOwnClears(slices.Clone(events), nil); len(got) != 9 {
		t.Fatal(len(got))
	}
	// Kept by their age, however many: the oldest past KeepCleared left
	for i := range 100 {
		noteOwnClears(at.Add(time.Duration(i) * time.Minute))
	}
	if c := ownClearTimes(); len(c) != 100 {
		t.Fatal(len(c))
	}
	noteOwnClears(at.Add(activity.KeepCleared + 30*time.Minute + time.Second))
	if c := ownClearTimes(); len(c) != 70 || c[0] != at.Add(31*time.Minute) {
		t.Fatal(len(c), c[0])
	}
}
