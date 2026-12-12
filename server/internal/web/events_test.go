package web

import (
	"testing"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/events"
)

// Defender's detections in the panel's words: its ids named in the language, the path without Defender's "file:_",
// an id not known as it is.
func TestThreatText(t *testing.T) {
	f := map[string]string{"threat": "Virus:DOS/EICAR_Test_File", "severity": "5", "path": `file:_C:\wmtrial\eicar.com`,
		"user": `WM-TEST-PRO\tester`, "action": "9"}
	e := events.Stored{Kind: agentproto.EventThreat, Log: agentproto.DefenderLog, ID: 1116, Fields: f}
	if got, want := EventText("en", e), `Defender found Virus:DOS/EICAR_Test_File (severe) in C:\wmtrial\eicar.com (account WM-TEST-PRO\tester)`; got != want {
		t.Errorf("1116: %s", got)
	}
	e.ID, f["action"] = 1117, "2"
	if got := EventText("pl", e); got != `Działanie Defendera wobec Virus:DOS/EICAR_Test_File (poważny) w C:\wmtrial\eicar.com: poddano kwarantannie` {
		t.Errorf("1117: %s", got)
	}
	f["severity"], f["action"] = "7", "77"
	if got := EventText("en", e); got != `Defender's action on Virus:DOS/EICAR_Test_File (7) in C:\wmtrial\eicar.com: 77` {
		t.Errorf("unknown ids: %s", got)
	}
}

// A detection's path in words, and its alert's: a file's without "file:_", the others' kinds said, "?" for none.
func TestDefenderPath(t *testing.T) {
	for in, want := range map[string]string{
		`file:_C:\x\eicar.com`:                           `C:\x\eicar.com`,
		`behavior:_process: C:\x.exe, pid:1`:             `behavior: process: C:\x.exe, pid:1`,
		`containerfile:_C:\a.zip; file:_C:\a.zip->b.exe`: `containerfile: C:\a.zip; C:\a.zip->b.exe`,
		``: `?`,
	} {
		if got := DefenderPath(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	a := alerts.Alert{Kind: alerts.Threat, Subject: "detection:{1}", Detail: "Virus:DOS/EICAR_Test_File\tfile:_C:\\x\\eicar.com"}
	if got := AlertText("en", a); got != `Defender found Virus:DOS/EICAR_Test_File: C:\x\eicar.com` {
		t.Errorf("the alert: %s", got)
	}
	e := events.Stored{Kind: agentproto.EventThreat, ID: 1116, Fields: map[string]string{"threat": "Behavior:Win32/X"}}
	if got := EventText("en", e); got != `Defender found Behavior:Win32/X (?) in ? (account ?)` {
		t.Errorf("empty fields: %s", got)
	}
}

// A refusal of the agent's in words: what, why, its key; its alert's.
func TestRefusedText(t *testing.T) {
	e := events.Stored{Kind: agentproto.EventRefused, Log: agentproto.AgentLog, ID: 1,
		Fields: map[string]string{"what": "state", "why": "a signature that doesn't verify", "signer": "k1"}}
	if got := EventText("pl", e); got != "Agent odrzucił stan: a signature that doesn't verify (klucz k1)" {
		t.Errorf("the event: %s", got)
	}
	e.Fields = map[string]string{"what": "newthing"}
	if got := EventText("en", e); got != "The agent refused newthing: ? (key ?)" {
		t.Errorf("an unknown what: %s", got)
	}
	a := alerts.Alert{Kind: alerts.Refused, Subject: "7", Detail: "stop\tits signer may not stop it"}
	if got := AlertText("en", a); got != "The agent refused a job's stop: its signer may not stop it" {
		t.Errorf("the alert: %s", got)
	}
}
