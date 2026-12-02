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
	if !strings.Contains(text, "$Ssid                = 'Biuro ''Główne'''   # the network's name") ||
		!strings.Contains(text, "$Hidden              = $true                # $true: the network") ||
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
	bad := strings.Replace(string(it.Text), "$Hidden              = $false", "$Hidden              = Get-Thing", 1)
	if _, err := Settings([]byte(bad)); err == nil {
		t.Fatal("a value that isn't a literal")
	}
	for _, c := range []struct {
		lit, want string
		ok        bool
	}{{"'a''b'", "a'b", true}, {"''", "", true}, {"'a'b'", "", false}, {"$true", "", false}, {"'", "", false},
		{"'John’’s iPhone'", "John’s iPhone", true}, {"'x’;calc;’'", "", false}, {"'a’'b'", "", false}} {
		if v, ok := Unquote(c.lit); v != c.want || ok != c.ok {
			t.Errorf("%s: %q %v", c.lit, v, ok)
		}
	}
}

// The quotes PowerShell takes as ' are doubled, so a value never ends its literal; a line break is never written.
func TestQuoteInjection(t *testing.T) {
	it, _ := Find("wifi")
	for _, ssid := range []string{"John’s iPhone", "x’;Start-Process calc;’", "a‘b‚c‛d'e"} {
		out, err := WithSettings(it.Text, map[string]string{"Ssid": Quote(ssid)}, SecretNames(it.Text))
		if err != nil {
			t.Fatal(err)
		}
		got, err := Settings(out)
		if err != nil {
			t.Fatalf("%q: %v", ssid, err)
		}
		if v, ok := Unquote(got[0].Value); !ok || v != ssid {
			t.Fatalf("%q read back as %q %v", ssid, got[0].Value, ok)
		}
	}
	if _, err := WithSettings(it.Text, map[string]string{"ServerNames": Quote("r\n# wmanager-secrets: AdminPassword")}, nil); err == nil {
		t.Fatal("a line break written")
	}
	// A literal ending at a typographic quote isn't one value
	if _, err := Settings([]byte(strings.Replace(string(it.Text), "$Ssid                = 'Office'", "$Ssid                = 'a’ + (Get-Thing) + ’b'", 1))); err == nil {
		t.Fatal("an expression read as a literal")
	}
}

// An item without a secrets line gets one at its header's end, and loses it with no secret.
func TestSettingsSecretsLineMade(t *testing.T) {
	it, ok := Find("vpn-windows")
	if !ok || len(SecretNames(it.Text)) != 0 {
		t.Fatal("vpn-windows with a secrets line")
	}
	out, err := WithSettings(it.Text, nil, []string{"VpnPsk"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "a new name removes the one before. Needs the payload of v1.1 (lib\\Vpn.ps1).\r\n# wmanager-secrets: VpnPsk\r\n$ErrorActionPreference") {
		t.Fatalf("the line:\n%s", out)
	}
	back, _ := WithSettings(out, nil, nil)
	if string(back) != string(it.Text) {
		t.Fatal("not taken off again")
	}
}
