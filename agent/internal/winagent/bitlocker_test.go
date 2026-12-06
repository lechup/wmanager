package winagent

import (
	"errors"
	"strings"
	"testing"
)

// The script's output read in form only, ids in upper case; an error never holds the output (it has passwords).
func TestParseKeys(t *testing.T) {
	const pw = "000000-111111-222222-333333-444444-555555-666666-000011"
	keys, unread, err := parseKeys([]byte(`{"keys":[{"drive":"C:","protector":"{52809f70-08c8-47ba-8fac-8f2aa578a221}","password":"` + pw + `"}],"unread":["E:","x"]}`))
	if err != nil || len(keys) != 1 || keys[0].Protector != "{52809F70-08C8-47BA-8FAC-8F2AA578A221}" || keys[0].Password != pw ||
		len(unread) != 1 || unread[0] != "E:" {
		t.Fatalf("%+v %v %v", keys, unread, err)
	}
	if keys, unread, err := parseKeys([]byte(`{"keys":[],"unread":[]}`)); err != nil || len(keys) != 0 || unread == nil {
		t.Fatalf("none: %v %v %v", keys, unread, err)
	}
	for name, raw := range map[string]string{
		"not JSON":       `{"keys": [{"password": "` + pw + `"`,
		"a bad password": `{"keys":[{"drive":"C:","protector":"{52809F70-08C8-47BA-8FAC-8F2AA578A221}","password":"` + pw[:50] + `"}]}`,
		"a bad id":       `{"keys":[{"drive":"C:","protector":"52809F70","password":"` + pw + `"}]}`,
	} {
		_, _, err := parseKeys([]byte(raw))
		if !errors.Is(err, ErrKeysNotRead) || strings.Contains(err.Error(), pw[:20]) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
