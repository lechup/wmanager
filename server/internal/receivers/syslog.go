package receivers

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The syslog receivers' messages (v1.3, requirement 21c; docs/siem.md): RFC 5424 messages over TLS, framed as RFC 5425
// says (the length, a space, the message), each the event's JSON or a CEF line (ArcSight's Common Event Format).

// CEFVersion is the version of wmanager's CEF fields (the header's Device Version): it changes when they do.
const CEFVersion = "1"

// facility is local0's: syslog's priority is facility*8 + severity.
const facility = 16

// Syslog's severities.
const (
	sevWarning = 4
	sevNotice  = 5
	sevInfo    = 6
)

// severity is an event's syslog severity and CEF severity (0 to 10).
func severity(e Event, data map[string]any) (int, int) {
	switch e.Type {
	case "alert":
		if e.Kind == "started" {
			return sevWarning, 6
		}
		return sevNotice, 3
	case "security":
		return sevWarning, 6
	case "computer":
		if e.Kind == "lost_step" {
			return sevWarning, 7
		}
		return sevNotice, 3
	case "run":
		if s, _ := data["status"].(string); s == "failed" || s == "refused" {
			return sevWarning, 5
		}
		return sevInfo, 2
	case "gap":
		return sevWarning, 5
	case "audit":
		return sevInfo, 3
	}
	return sevInfo, 1 // report, company, test
}

// frame frames a message as RFC 5425 says: its length in octets, a space, the message.
func frame(msg []byte) []byte {
	return append([]byte(strconv.Itoa(len(msg))+" "), msg...)
}

// rfc5424 is an event's RFC 5424 message: local0, the event's time, the server's host, APP-NAME wmanager, MSGID the
// event's type, no structured data, and the message (the event's JSON, or its CEF line).
func rfc5424(e Event, host string, msg string, sev int) []byte {
	if host == "" {
		host = "-"
	}
	return []byte(fmt.Sprintf("<%d>1 %s %s wmanager - %s - %s", facility*8+sev, e.At.UTC().Format("2006-01-02T15:04:05.000000Z"),
		printable(host, 255), printable(e.Type, 32), msg))
}

// printable keeps a header field of a syslog message to its printable ASCII, at most n characters ("-" for none).
func printable(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if r > 32 && r < 127 && b.Len() < n {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// jsonMessage is an event's JSON as a syslog message carries it: the company with the event.
type jsonMessage struct {
	Company Company `json:"company"`
	Event
}

func jsonLine(e Event, c Company) (string, error) {
	b, err := json.Marshal(jsonMessage{Company: c, Event: e}, json.Deterministic(true))
	return string(b), err
}

// cefHeader escapes a header field of CEF: a backslash and a pipe.
func cefHeader(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\r", " ", "\n", " ").Replace(s)
	return s
}

// cefValue escapes an extension's value of CEF: a backslash, an equals sign, and the line breaks.
func cefValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r", `\r`, "\n", `\n`).Replace(s)
}

// MaxCEFValue is the longest value of an extension (CEF's msg takes 1023 characters).
const MaxCEFValue = 1023

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

// cef is an event's CEF line: CEF:0|wmanager|wmanager-server|CEFVersion|<type>.<kind>|<name>|<severity>|<extensions>,
// the extensions those of CEF's own dictionary (docs/siem.md names each).
func cef(e Event, c Company, host string, data map[string]any, sev int) string {
	class := e.Type
	if e.Kind != "" {
		class += "." + e.Kind
	}
	name := strings.TrimSpace(e.Type + " " + e.Kind)
	type kv struct{ k, v string }
	ext := []kv{{"rt", strconv.FormatInt(e.At.UnixMilli(), 10)}, {"cat", e.Type}}
	if e.Kind != "" {
		ext = append(ext, kv{"act", e.Kind})
	}
	if e.Seq > 0 {
		ext = append(ext, kv{"externalId", strconv.FormatInt(e.Seq, 10)})
	}
	if host != "" {
		ext = append(ext, kv{"dvchost", host})
	}
	ext = append(ext, kv{"cs1Label", "companyId"}, kv{"cs1", c.ID}, kv{"cs2Label", "companyName"}, kv{"cs2", c.Name})
	str := func(k string) string {
		switch v := data[k].(type) {
		case string:
			return v
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		case nil:
			return ""
		default:
			b, _ := json.Marshal(v, json.Deterministic(true))
			return string(b)
		}
	}
	add := func(k, v string) {
		if v != "" {
			ext = append(ext, kv{k, v})
		}
	}
	addLabeled := func(key, label, v string) {
		if v != "" {
			ext = append(ext, kv{key + "Label", label}, kv{key, v})
		}
	}
	ms := func(k string) string {
		t, err := time.Parse(time.RFC3339Nano, str(k))
		if err != nil {
			return ""
		}
		return strconv.FormatInt(t.UnixMilli(), 10)
	}
	computer := func() {
		add("dhost", str("computer_name"))
		if str("computer_name") == "" {
			add("dhost", str("name"))
		}
		addLabeled("cs3", "computerId", str("computer"))
	}
	switch e.Type {
	case "alert":
		msg := strings.TrimSpace(str("subject") + " " + str("detail"))
		if str("network") != "" || str("network_name") != "" {
			// A network's (v1.4): its device (or the network) the host, the network's id its own key (cs3 is a
			// computer's id to a receiver), its name before the message
			add("dhost", cmp.Or(str("device_name"), str("network_name")))
			addLabeled("cs5", "networkId", str("network"))
			msg = str("network_name") + ": " + msg
		} else {
			computer()
		}
		addLabeled("cs4", "alertKind", str("kind"))
		add("msg", msg)
		add("start", ms("started_at"))
		add("end", ms("ended_at"))
	case "audit":
		var entry struct {
			Actor   string         `json:"actor"`
			Action  string         `json:"action"`
			Details jsontext.Value `json:"details"`
		}
		_ = json.Unmarshal([]byte(str("entry")), &entry)
		add("suser", entry.Actor)
		addLabeled("cn1", "auditSeq", str("seq"))
		addLabeled("cs5", "entryHash", str("hash"))
		add("msg", string(entry.Details))
	case "security":
		computer()
		addLabeled("cs4", "log", str("log"))
		addLabeled("cn1", "eventId", str("event_id"))
		addLabeled("cn2", "record", str("record"))
		add("msg", str("fields"))
	case "computer":
		computer()
		addLabeled("cs4", "step", str("step"))
		addLabeled("cs5", "mark", str("mark"))
		add("msg", str("detail"))
	case "run":
		addLabeled("cs3", "computerId", str("computer"))
		if e.Kind == "job" {
			addLabeled("cs4", "job", str("job"))
		} else {
			addLabeled("cs4", "action", str("action"))
			addLabeled("cs5", "runId", str("id"))
		}
		add("outcome", str("status"))
		addLabeled("cn1", "exitCode", str("exit_code"))
		addLabeled("cn2", "tookMs", str("took_ms"))
		add("msg", str("reason"))
	case "report":
		add("msg", str("month"))
	case "company": // announced (when, the date planned), closed (when, deleted after), withdrawn, reopened
		addLabeled("cs4", "closeOn", str("close_on"))
		add("start", ms("announced_at"))
		add("start", ms("closed_at"))
		add("end", ms("deleted_after"))
	case "gap":
		addLabeled("cn1", "from", strconv.FormatInt(e.From, 10))
		addLabeled("cn2", "to", strconv.FormatInt(e.To, 10))
		add("msg", fmt.Sprintf("events %d to %d are no longer kept", e.From, e.To))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CEF:0|wmanager|wmanager-server|%s|%s|%s|%d|", CEFVersion, cefHeader(class), cefHeader(name), sev)
	for i, x := range ext {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(x.k + "=" + cefValue(clip(x.v, MaxCEFValue)))
	}
	return b.String()
}

// syslogMessage is an event's framed message for a syslog receiver of the format ("json" or "cef").
func syslogMessage(e Event, c Company, host, format string) ([]byte, error) {
	data := map[string]any{}
	if len(e.Data) > 0 {
		if err := json.Unmarshal(e.Data, &data); err != nil {
			data = map[string]any{}
		}
	}
	sev, cefSev := severity(e, data)
	var msg string
	if format == "cef" {
		msg = cef(e, c, host, data, cefSev)
	} else {
		var err error
		if msg, err = jsonLine(e, c); err != nil {
			return nil, err
		}
	}
	return frame(rfc5424(e, host, msg, sev)), nil
}
