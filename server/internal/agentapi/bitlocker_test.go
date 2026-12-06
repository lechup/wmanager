package agentapi

import (
	"encoding/json/v2"
	"strings"
	"testing"
)

// The poll's bitlocker_held: left out when not asked for or not known (nil), an empty list when the server holds none,
// which the agent tells apart (docs/agent.md "BitLocker's recovery keys").
func TestPollBitLockerHeld(t *testing.T) {
	for held, want := range map[*[]string]string{nil: "", {}: `"bitlocker_held":[]`, {"{A}"}: `"bitlocker_held":["{A}"]`} {
		var n news
		if held != nil {
			n.BitLockerHeld = *held
		}
		b, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(b); want == "" && strings.Contains(got, "bitlocker_held") || want != "" && !strings.Contains(got, want) {
			t.Errorf("%v: %s", held, got)
		}
	}
}
