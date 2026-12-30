package api

import "testing"

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"wm.example.com":              "https://wm.example.com",
		"https://WM.Example.com/":     "https://wm.example.com",
		"https://wm.example.com:443":  "https://wm.example.com",
		"https://wm.example.com:8443": "https://wm.example.com:8443",
		" https://wm.example.com ":    "https://wm.example.com",
		"https://[::1]:8443":          "https://[::1]:8443",
		"https://[0:0:0:0:0:0:0:1]":   "https://[::1]",
		"https://[2001:DB8:0::7]:443": "https://[2001:db8::7]",
		"https://192.0.2.7":           "https://192.0.2.7",
	} {
		got, err := Normalize(in)
		if err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", in, got, err, want)
		}
		if again, err := Normalize(got); err != nil || again != got {
			t.Errorf("Normalize(%q) = %q, %v; not what it gave", got, again, err)
		}
	}
	for _, in := range []string{"http://wm.example.com", "https://user@wm.example.com", "https://wm.example.com/panel",
		"https://wm.example.com?x", "https://wm.example.com#x", "https://wm.example.com:0", "https://wm.example.com:99999",
		"https://", "ftp://wm.example.com", "https://wm.example.com:08443x", "https://..", "https://.",
		"https://a%c2%9b31m", "https://wm_example.com", "https://-wm.example.com", "https://wm..example.com",
		"https://[fe80::1%25eth0]", "https://[not-ip]", "https://[::ffff:1.2.3.4]", "https://[::ffff:102:304]",
		"https://[::1.2.3.4]", "https://10.1", "https://0x7f.1", "https://192.0.2.07", "https://192.0.2.256",
		"https://wm.example.1"} {
		if got, err := Normalize(in); err == nil {
			t.Errorf("Normalize(%q) = %q, want a refusal", in, got)
		}
	}
}
