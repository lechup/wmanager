package receivers

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/internal/safehttp"
)

// sentinel is CEF's dictionary as Microsoft Sentinel's CommonSecurityLog maps it (learn.microsoft.com, "CEF and
// CommonSecurityLog field mapping"): every key wmanager writes has a column there (docs/siem.md); Elastic's decoder,
// which takes the same dictionary, was run in trial 35.
var sentinel = map[string]string{
	"act": "DeviceAction", "cat": "DeviceEventCategory", "dhost": "DestinationHostName", "dvchost": "DeviceName",
	"end": "EndTime", "externalId": "ExternalID", "msg": "Message", "outcome": "EventOutcome", "rt": "ReceiptTime",
	"start": "StartTime", "suser": "SourceUserName",
	"cs1": "DeviceCustomString1", "cs1Label": "DeviceCustomString1Label", "cs2": "DeviceCustomString2",
	"cs2Label": "DeviceCustomString2Label", "cs3": "DeviceCustomString3", "cs3Label": "DeviceCustomString3Label",
	"cs4": "DeviceCustomString4", "cs4Label": "DeviceCustomString4Label", "cs5": "DeviceCustomString5",
	"cs5Label": "DeviceCustomString5Label", "cn1": "DeviceCustomNumber1", "cn1Label": "DeviceCustomNumber1Label",
	"cn2": "DeviceCustomNumber2", "cn2Label": "DeviceCustomNumber2Label",
}

// extensions splits a CEF line's extensions into keys and their (escaped) values.
func extensions(t *testing.T, line string) map[string]string {
	t.Helper()
	// Past the header: 7 pipes, but those escaped (\|)
	idx := 0
	for n := 0; n < 7; n++ {
		i := strings.Index(line[idx:], "|")
		for i > 0 && line[idx+i-1] == '\\' {
			j := strings.Index(line[idx+i+1:], "|")
			i += j + 1
		}
		idx += i + 1
	}
	ext := line[idx:]
	out := map[string]string{}
	keys := regexp.MustCompile(`(?:^| )([A-Za-z0-9]+)=`).FindAllStringSubmatchIndex(ext, -1)
	for i, k := range keys {
		end := len(ext)
		if i+1 < len(keys) {
			end = keys[i+1][0]
		}
		out[ext[k[2]:k[3]]] = ext[k[1]:end]
	}
	return out
}

func TestCEF(t *testing.T) {
	at := time.Date(2026, 12, 12, 9, 30, 0, 123456000, time.UTC)
	c := Company{"0b0c1c39-3f7e-4f8a-9c55-2d1c8a6f0e11", "Acme|Corp"}
	for _, tc := range []struct {
		e      Event
		header string
		want   map[string]string
		sev    int
	}{
		{Event{Seq: 41, At: at, Type: "alert", Kind: "started", Data: jsontext.Value(`{"alert":7,"computer":"` + strings.Repeat("a", 64) +
			`","computer_name":"OFFICE-01","kind":"disk","subject":"C:","detail":"5% free","started_at":"2026-12-12T09:29:00Z","ended_at":null}`)},
			"CEF:0|wmanager|wmanager-server|1|alert.started|alert started|6|",
			map[string]string{"dhost": "OFFICE-01", "cs3": strings.Repeat("a", 64), "cs4": "disk", "msg": "C: 5% free", "externalId": "41",
				"rt": "1797067800123", "start": "1797067740000", "cs2": "Acme|Corp", "act": "started", "cat": "alert", "dvchost": "wm.example.com"}, 4},
		{Event{Seq: 41, At: at, Type: "alert", Kind: "ended", Data: jsontext.Value(`{"alert":8,"computer":null,"computer_name":"",` +
			`"network":"5e0c1c39-3f7e-4f8a-9c55-2d1c8a6f0e11","network_name":"Office","device_name":"Printer","kind":"supply",` +
			`"subject":"x:0:Black","detail":"Black\t5","started_at":"2026-12-12T09:29:00Z","ended_at":"2026-12-12T09:30:00Z"}`)},
			"CEF:0|wmanager|wmanager-server|1|alert.ended|alert ended|3|",
			map[string]string{"dhost": "Printer", "cs5": "5e0c1c39-3f7e-4f8a-9c55-2d1c8a6f0e11", "cs5Label": "networkId", "cs4": "supply",
				"msg": "Office: x:0:Black Black\t5", "start": "1797067740000", "end": "1797067800000"}, 5},
		{Event{Seq: 42, At: at, Type: "audit", Kind: "token.make", Data: jsontext.Value(`{"seq":9,"hash":"ab","entry":"{\"seq\":9,\"actor\":\"account:x\",\"action\":\"token.make\",\"details\":{\"name\":\"a=b\\nc\"}}"}`)},
			"CEF:0|wmanager|wmanager-server|1|audit.token.make|audit token.make|3|",
			map[string]string{"suser": "account:x", "cn1": "9", "cs5": "ab", "msg": `{"name":"a\=b\\nc"}`}, 6},
		{Event{Seq: 43, At: at, Type: "run", Kind: "action", Data: jsontext.Value(`{"id":"r1","action":"restart","computer":"c1","status":"failed","exit_code":1,"took_ms":30,"reason":"bad"}`)},
			"CEF:0|wmanager|wmanager-server|1|run.action|run action|5|",
			map[string]string{"cs4": "restart", "cs5": "r1", "outcome": "failed", "cn1": "1", "cn2": "30", "msg": "bad", "cs3": "c1"}, 4},
		// (as PostgreSQL writes a timestamptz and a date in JSON)
		{Event{Seq: 44, At: at, Type: "company", Kind: "announced", Data: jsontext.Value(`{"name":"Acme|Corp","announced_at":"2026-12-12T09:29:00+00:00","close_on":"2026-12-19"}`)},
			"CEF:0|wmanager|wmanager-server|1|company.announced|company announced|1|",
			map[string]string{"cs4": "2026-12-19", "cs4Label": "closeOn", "start": "1797067740000", "act": "announced", "cat": "company"}, 6},
		{Event{Seq: 45, At: at, Type: "company", Kind: "closed", Data: jsontext.Value(`{"name":"Acme","closed_at":"2026-12-12T09:29:00.5+00:00","deleted_after":"2026-12-19T09:29:00.5+00:00"}`)},
			"CEF:0|wmanager|wmanager-server|1|company.closed|company closed|1|",
			map[string]string{"start": "1797067740500", "end": "1797672540500", "act": "closed", "cat": "company"}, 6},
		{Event{At: at, Type: "gap", From: 5, To: 9},
			"CEF:0|wmanager|wmanager-server|1|gap|gap|5|",
			map[string]string{"cn1": "5", "cn2": "9", "msg": "events 5 to 9 are no longer kept"}, 4},
	} {
		msg, err := syslogMessage(tc.e, c, "wm.example.com", "cef")
		if err != nil {
			t.Fatal(err)
		}
		s := string(msg)
		n, rest, _ := strings.Cut(s, " ")
		if n != strconv.Itoa(len(rest)) {
			t.Fatalf("the frame's length %s for %d octets", n, len(rest))
		}
		wantStart := "<" + strconv.Itoa(16*8+tc.sev) + ">1 2026-12-12T09:30:00.123456Z wm.example.com wmanager - " + tc.e.Type + " - "
		if !strings.HasPrefix(rest, wantStart) {
			t.Fatalf("the RFC 5424 header:\n%s\nwant\n%s", rest, wantStart)
		}
		line := strings.TrimPrefix(rest, wantStart)
		if !strings.HasPrefix(line, tc.header) {
			t.Fatalf("the CEF header:\n%s\nwant %s", line, tc.header)
		}
		ext := extensions(t, line)
		for k, v := range tc.want {
			if ext[k] != v {
				t.Errorf("%s: %s=%q, want %q", tc.e.Type, k, ext[k], v)
			}
		}
		for k := range ext {
			if sentinel[k] == "" {
				t.Errorf("%s: the key %q isn't one of CEF's dictionary that Sentinel maps", tc.e.Type, k)
			}
		}
	}
	// The header escapes a pipe and a backslash; a value its equals signs, backslashes and line breaks
	if got := cefHeader(`a|b\c`); got != `a\|b\\c` {
		t.Fatalf("the header's escape: %s", got)
	}
	if got := cefValue("a=b\\c\nd\re"); got != `a\=b\\c\nd\re` {
		t.Fatalf("a value's escape: %s", got)
	}
	// A JSON message: the event with its company
	msg, _ := syslogMessage(Event{Seq: 1, At: at, Type: "report", Kind: "made", Data: jsontext.Value(`{"month":"2026-11"}`)}, c, "", "json")
	if !strings.Contains(string(msg), `<134>1 2026-12-12T09:30:00.123456Z - wmanager - report - {"company":{"id":"0b0c1c39`) ||
		!strings.Contains(string(msg), `"data":{"month":"2026-11"}`) {
		t.Fatalf("a JSON message: %s", msg)
	}
}

// TestSamples writes a syslog message of each event's type, CEF and JSON, to the file WMANAGER_SIEM_SAMPLES names, one
// a line without its frame: what trial 35 gave the SIEMs' parsers (docs/trials.md).
func TestSamples(t *testing.T) {
	path := os.Getenv("WMANAGER_SIEM_SAMPLES")
	if path == "" {
		t.Skip("WMANAGER_SIEM_SAMPLES names no file")
	}
	at := time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC)
	c := Company{"0b0c1c39-3f7e-4f8a-9c55-2d1c8a6f0e11", "Acme"}
	pc := strings.Repeat("a", 64)
	evs := []Event{
		{Seq: 1, At: at, Type: "alert", Kind: "started", Data: jsontext.Value(`{"alert":7,"computer":"` + pc + `","computer_name":"OFFICE-01","kind":"disk","subject":"C:","detail":"5% free","started_at":"2026-12-12T09:29:00Z","ended_at":null}`)},
		{Seq: 2, At: at, Type: "audit", Kind: "token.make", Data: jsontext.Value(`{"seq":9,"hash":"` + strings.Repeat("b", 64) + `","entry":"{\"seq\":9,\"at\":\"2026-12-12T09:30:00Z\",\"chain\":\"company:x\",\"actor\":\"account:1\",\"action\":\"token.make\",\"details\":{\"name\":\"SIEM\"}}"}`)},
		{Seq: 3, At: at, Type: "security", Kind: "usb", Data: jsontext.Value(`{"computer":"` + pc + `","computer_name":"OFFICE-01","at":"2026-12-12T09:28:00Z","log":"Microsoft-Windows-DriverFrameworks-UserMode/Operational","event_id":2003,"record":1234,"fields":{"device":"USB\\VID_0781&PID_5581"},"received_at":"2026-12-12T09:29:00Z"}`)},
		{Seq: 4, At: at, Type: "computer", Kind: "lost_step", Data: jsontext.Value(`{"computer":"` + pc + `","name":"OFFICE-01","mark":"` + strings.Repeat("c", 64) + `","step":"locked","detail":"BitLocker recovery","at":"2026-12-12T09:27:00Z"}`)},
		{Seq: 5, At: at, Type: "run", Kind: "job", Data: jsontext.Value(`{"job":"j-update","seq":11,"computer":"` + pc + `","status":"failed","exit_code":1,"took_ms":1500,"reason":"","started_at":"2026-12-12T09:20:00Z","ended_at":"2026-12-12T09:21:00Z"}`)},
		{Seq: 6, At: at, Type: "report", Kind: "made", Data: jsontext.Value(`{"month":"2026-11","made_at":"2026-12-01T03:00:00Z"}`)},
		{At: at, Type: "gap", From: 7, To: 9},
	}
	var out strings.Builder
	for _, format := range []string{"cef", "json"} {
		for _, e := range evs {
			m, err := syslogMessage(e, c, "wm.example.com", format)
			if err != nil {
				t.Fatal(err)
			}
			_, msg, _ := strings.Cut(string(m), " ")
			out.WriteString(msg + "\n")
		}
	}
	if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	// With WMANAGER_SIEM_OTLP (a URL) they go to that OpenTelemetry receiver too, as OTLP, with an Authorization header
	// (trial 37), checked against WMANAGER_SIEM_CA with the client certificate of WMANAGER_SIEM_CLIENT when they are set
	if u := os.Getenv("WMANAGER_SIEM_OTLP"); u != "" {
		tg := target{id: "trial", company: c.ID, name: c.Name, url: u, kind: "otlp", headers: []byte(`[{"name":"Authorization","value":"Bearer trial"}]`)}
		if f := os.Getenv("WMANAGER_SIEM_CA"); f != "" {
			ca, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(os.Getenv("WMANAGER_SIEM_CLIENT"))
			if err != nil {
				t.Fatal(err)
			}
			cert, key, _ := strings.Cut(string(b), "-----BEGIN PRIVATE KEY-----")
			tg.ca, tg.cert, tg.key = string(ca), cert, "-----BEGIN PRIVATE KEY-----"+key
		}
		s := &Sender{Client: safehttp.Guard(nil, true), Host: "wm.example.com", Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
		// Their time now: Loki shows lines hours older than its newest only from its store (trial 37)
		for i := range evs {
			evs[i].At = time.Now().UTC()
		}
		if err := s.otlp(context.Background(), tg, evs, false); err != nil {
			t.Fatalf("otlp: %v", err)
		}
		return
	}
	// With WMANAGER_SIEM_ADDRESS (host:port) they go over TLS to that receiver too, checked against the CA in the file
	// WMANAGER_SIEM_CA, with the client certificate and its key in the file WMANAGER_SIEM_CLIENT (made when it isn't)
	addr := os.Getenv("WMANAGER_SIEM_ADDRESS")
	if addr == "" {
		return
	}
	ca, err := os.ReadFile(os.Getenv("WMANAGER_SIEM_CA"))
	if err != nil {
		t.Fatal(err)
	}
	client := os.Getenv("WMANAGER_SIEM_CLIENT")
	b, err := os.ReadFile(client)
	if errors.Is(err, fs.ErrNotExist) {
		cert, key, _, err := clientCert(c.ID, "trial", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(client, []byte(cert+key), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Skip("made the client certificate: the receiver trusts it, then the test runs again")
	} else if err != nil {
		t.Fatal(err)
	}
	cert, key, _ := strings.Cut(string(b), "-----BEGIN PRIVATE KEY-----")
	s := &Sender{Dial: (&net.Dialer{}).DialContext, Host: "wm.example.com"}
	for _, format := range []string{"cef", "json"} {
		tg := target{id: "trial", company: c.ID, name: c.Name, url: addr, kind: "syslog", format: format, ca: string(ca), cert: cert,
			key: "-----BEGIN PRIVATE KEY-----" + key}
		if err := s.syslog(context.Background(), tg, evs, false); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
	}
}
