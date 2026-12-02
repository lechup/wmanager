package library

import (
	"bytes"
	"strings"
	"testing"
)

// An item's settings read and written: the comments kept in their column, the secrets line set or left out, the
// item itself given back as it is; a line the parser doesn't follow refused.
func TestSettings(t *testing.T) {
	it, ok := Find("wifi")
	if !ok {
		t.Fatal("no wifi item")
	}
	got, err := Settings(it.Text)
	if err != nil || len(got) < 10 || got[0] != (Setting{"Ssid", "'Office'", "the network's name (1-32 bytes)"}) {
		t.Fatalf("the settings: %v %+v", err, got)
	}
	values := map[string]string{}
	for _, s := range got {
		values[s.Name] = s.Value
	}
	same, err := WithSettings(it.Text, values, SecretNames(it.Text))
	if err != nil || !bytes.Equal(same, it.Text) {
		t.Fatalf("the item itself: %v\n%s", err, same)
	}
	values["Ssid"], values["Hidden"] = Quote("Biuro 'Główne'"), Bool(true)
	out, err := WithSettings(it.Text, values, []string{"OfficePass", "Other"})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "$Ssid              = 'Biuro ''Główne''' # the network's name") ||
		!strings.Contains(text, "$Hidden            = $true             # $true: the network") ||
		!strings.Contains(text, "\r\n# wmanager-secrets: OfficePass, Other\r\n") || !bytes.HasPrefix(out, []byte("\ufeff")) {
		t.Fatalf("set:\n%s", text)
	}
	back, _ := Settings(out)
	if v, ok := Unquote(back[0].Value); !ok || v != "Biuro 'Główne'" {
		t.Fatalf("read back: %q", back[0].Value)
	}
	if SecretNames(out)[1] != "Other" {
		t.Fatalf("the secrets: %v", SecretNames(out))
	}
	none, _ := WithSettings(it.Text, nil, nil)
	if strings.Contains(string(none), "# wmanager-secrets:") || len(SecretNames(none)) != 0 {
		t.Fatal("no secrets: no line")
	}
	if _, err := WithSettings(it.Text, map[string]string{"Nope": "1"}, nil); err == nil {
		t.Fatal("a setting the item hasn't")
	}
	bad := strings.Replace(string(it.Text), "$Hidden            = $false", "$Hidden            = Get-Thing", 1)
	if _, err := Settings([]byte(bad)); err == nil {
		t.Fatal("a value that isn't a literal")
	}
	for _, c := range []struct {
		lit, want string
		ok        bool
	}{{"'a''b'", "a'b", true}, {"''", "", true}, {"'a'b'", "", false}, {"$true", "", false}, {"'", "", false}} {
		if v, ok := Unquote(c.lit); v != c.want || ok != c.ok {
			t.Errorf("%s: %q %v", c.lit, v, ok)
		}
	}
}
