package web

import (
	"testing"

	"github.com/lechup/wmanager/internal/agentproto"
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
