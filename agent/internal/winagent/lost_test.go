package winagent

import (
	"encoding/base64"
	"strings"
	"testing"
)

// The commands of a lost computer's steps: the built-in script, the call, its error's message; nothing but an id as
// the agent gives them in a removal, and the message as base64 data.
func TestLostCommands(t *testing.T) {
	c := lostCommand(callUnlock)
	if strings.HasPrefix(c, "\ufeff") || !strings.Contains(c, "function Unlock-WmLostVolume") || !strings.Contains(c, "try {\r\nUnlock-WmLostVolume\r\n} catch") {
		t.Fatalf("the command: %.300q", c)
	}
	if call, err := callRemove([]string{"{52809F70-08C8-47BA-8FAC-8F2AA578A221}"}); err != nil ||
		call != "Remove-WmLostProtectors -Keep @('{52809F70-08C8-47BA-8FAC-8F2AA578A221}')" {
		t.Fatalf("a removal: %q %v", call, err)
	}
	if call, err := callRemove(nil); err != nil || call != "Remove-WmLostProtectors -Keep @()" {
		t.Fatalf("none kept: %q %v", call, err)
	}
	for _, bad := range []string{"{x}'); Remove-Item C:\\ -Recurse; ('", "52809F70-08C8-47BA-8FAC-8F2AA578A221", "{52809f70-08c8-47ba-8fac-8f2aa578a221}"} {
		if _, err := callRemove([]string{bad}); err == nil {
			t.Errorf("taken: %q", bad)
		}
	}
	msg := "Zadzwoń: +48 600 100 200 'or' $(Remove-Item)"
	call := callForceRecovery(msg)
	b64 := strings.TrimSuffix(strings.TrimPrefix(call, "Invoke-WmForceRecovery -Message ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"), "')))")
	if got, err := base64.StdEncoding.DecodeString(b64); err != nil || string(got) != msg || strings.Contains(call, "Remove-Item") {
		t.Fatalf("the message: %q %v", call, err)
	}
}

// The longest command (a message of 300 letters of two bytes) fits Windows' command line (32767 characters) with room
// for the wipe's steps: its UTF-16 in base64, as -EncodedCommand takes it.
func TestLostCommandLength(t *testing.T) {
	c := lostCommand(callForceRecovery(strings.Repeat("ż", 300)))
	if n := base64.StdEncoding.EncodedLen(2 * len([]rune(c))); n > 24000 {
		t.Fatalf("the encoded command is %d characters", n)
	}
}

func TestParseVolume(t *testing.T) {
	for in, want := range map[string]string{
		`{"home":false,"protection":"on","recovery_passwords":["{52809F70-08C8-47BA-8FAC-8F2AA578A221}"]}`:     "on 1",
		`{"home":true,"protection":"suspended","recovery_passwords":"{52809F70-08C8-47BA-8FAC-8F2AA578A221}"}`: "suspended 1",
		`{"home":false,"protection":"off","recovery_passwords":[]}`:                                            "off 0",
		`{"home":false,"protection":"off","recovery_passwords":null}`:                                          "off 0",
	} {
		v, err := parseVolume([]byte(in))
		if err != nil || v.Protection+" "+string(rune('0'+len(v.RecoveryPasswords))) != want {
			t.Errorf("%s: %+v %v", in, v, err)
		}
	}
	for _, in := range []string{`{"protection":"maybe"}`, `{"protection":"on","recovery_passwords":["x"]}`, `not json`} {
		if _, err := parseVolume([]byte(in)); err == nil {
			t.Errorf("taken: %s", in)
		}
	}
}
