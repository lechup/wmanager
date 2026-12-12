package agentproto

import (
	"strings"
	"testing"
	"time"
)

// A security event's form (v1.2, requirement 29): its kind's fields only, one line each, a known log, a record, a time
// not far ahead.
func TestCheckEvent(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	ok := SecurityEvent{Kind: EventSignInFailed, At: now.Add(-time.Minute), Log: "Security", ID: 4625, Record: 1201,
		Fields: map[string]string{"account": "anna", "logon_type": "2", "status": "0xc000006d", "sub_status": "0xc000006a",
			"address": "-", "process": "C:\\Windows\\System32\\svchost.exe"}}
	if err := CheckEvent(ok, now); err != nil {
		t.Fatalf("a good one: %v", err)
	}
	for name, mod := range map[string]func(*SecurityEvent){
		"another kind":       func(e *SecurityEvent) { e.Kind = "keylogger" },
		"another field":      func(e *SecurityEvent) { e.Fields["password"] = "x" },
		"another log":        func(e *SecurityEvent) { e.Log = "Application" },
		"another kind's log": func(e *SecurityEvent) { e.Log = "System" },
		"another kind's id":  func(e *SecurityEvent) { e.ID = 4732 },
		"a year ago":         func(e *SecurityEvent) { e.At = now.Add(-MaxEventsBehind - time.Hour) },
		"a line separator":   func(e *SecurityEvent) { e.Fields["account"] = "anna\u2028root" },
		"no record":          func(e *SecurityEvent) { e.Record = 0 },
		"in an hour":         func(e *SecurityEvent) { e.At = now.Add(time.Hour) },
		"no time":            func(e *SecurityEvent) { e.At = time.Time{} },
		"two lines":          func(e *SecurityEvent) { e.Fields["account"] = "anna\nroot" },
		"a bidi override":    func(e *SecurityEvent) { e.Fields["account"] = "anna\u202e" },
		"a field too long":   func(e *SecurityEvent) { e.Fields["process"] = strings.Repeat("x", MaxEventField+1) },
		"not UTF-8":          func(e *SecurityEvent) { e.Fields["account"] = "\xff" },
	} {
		e := ok
		e.Fields = map[string]string{}
		for k, v := range ok.Fields {
			e.Fields[k] = v
		}
		mod(&e)
		if err := CheckEvent(e, now); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	for kind, fields := range EventFields {
		for _, src := range EventSources[kind] {
			for _, id := range src.IDs {
				e := SecurityEvent{Kind: kind, At: now, Log: src.Log, ID: id, Record: 1, Fields: map[string]string{}}
				for _, f := range fields {
					e.Fields[f] = "x"
				}
				if err := CheckEvent(e, now); err != nil {
					t.Errorf("%s with its fields: %v", kind, err)
				}
			}
		}
	}
	// A log cleared: from either of its logs, with its id there only
	cl := SecurityEvent{Kind: EventLogCleared, At: now, Log: "System", ID: 1102, Record: 1, Fields: map[string]string{"log": "System"}}
	if CheckEvent(cl, now) == nil {
		t.Error("the Security log's id from the System log taken")
	}
}

// A log's records of an epoch (made anew since), and a stretch lost said as a log made anew: one to its epoch's end only.
func TestRecordOfRenumbered(t *testing.T) {
	if RecordOf(0, 7) != 7 || RecordOf(2, 7) != 2<<40+7 {
		t.Fatal("the records of an epoch")
	}
	if !(LostEvents{Log: "Security", From: 106, To: RecordOf(1, 0) - 1}).Renumbered() ||
		(LostEvents{Log: "Security", From: 5, To: 900}).Renumbered() || (LostEvents{Log: "Security", From: RecordOf(1, 5), To: RecordOf(1, 900)}).Renumbered() {
		t.Fatal("a log made anew told from a roll-over")
	}
	if CheckLost(LostEvents{Log: "Security", From: RecordOf(3, 1), To: RecordOf(4, 0) - 1}) != nil {
		t.Fatal("a log made anew's stretch refused")
	}
}

// Defender's detections: its log, 1116 and 1117 only, their fields only.
func TestCheckThreat(t *testing.T) {
	now := time.Date(2026, 12, 12, 17, 0, 0, 0, time.UTC)
	e := SecurityEvent{Kind: EventThreat, At: now.Add(-time.Minute), Log: DefenderLog, ID: 1116, Record: 297,
		Fields: map[string]string{"threat": "Virus:DOS/EICAR_Test_File", "threat_id": "2147519003", "severity": "5", "category": "42",
			"source": "3", "process": `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "user": `WM-TEST-PRO\tester`,
			"path": `file:_C:\wmtrial\eicar.com`, "action": "9", "status": "1", "detection": "{7437A6C0-5E67-4558-8335-BF9E6114A2D2}",
			"error": "0x00000000"}}
	if err := CheckEvent(e, now); err != nil {
		t.Fatal(err)
	}
	e.ID = 1117
	if err := CheckEvent(e, now); err != nil {
		t.Fatal(err)
	}
	e.ID = 1118
	if CheckEvent(e, now) == nil {
		t.Fatal("1118 taken")
	}
	e.ID, e.Fields["Severity Name"] = 1116, "Poważny"
	if CheckEvent(e, now) == nil {
		t.Fatal("a name of Windows' taken")
	}
}
