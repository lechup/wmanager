package winagent

import (
	"encoding/base64"
	"strings"
	"testing"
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
