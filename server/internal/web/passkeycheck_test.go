package web

import "testing"

func TestLocalPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/": true, "/c/x/tokens": true, "/c/x/actions/1/pc/file": true,
		"": false, "x": false, "//evil.example": false, "/\\evil.example": false, "/\t/evil.example": false,
		"/\n/evil.example": false, "https://evil.example": false, "/a\x7f": false,
	} {
		if got := localPath(p); got != want {
			t.Errorf("localPath(%q) = %v", p, got)
		}
	}
}

func TestSectionOf(t *testing.T) {
	for p, want := range map[string]string{
		"/c/x/tokens": "/c/x/tokens", "/c/x/tokens/7/remove": "/c/x/tokens", "/c/x/computer/pc/bitlocker-key": "/c/x/computer/pc",
		"/c/x/loki-clear": "/c/x", "/c/x/token": "/c/x", "/c/x/installer": "/c/x", "/c/x/member/a": "/c/x/member/a", "/c/x/member/a/end-sessions": "/c/x",
		"/c/x/alerts/webhook/remove": "/c/x/alerts", "/c/x/sso/domain": "/c/x/sso", "/c/x/receivers/r/cert": "/c/x/receivers",
		"/c/x/passkeys": "/c/x/passkeys", "/c/x": "/c/x", "/admin": "/", "/c/x/record/bios-password": "/c/x/records",
		"/c/x/computer/pc/bios-password": "/c/x/computer/pc", "/c/x/alerts/settings": "/c/x/alerts", "/c/x/compliance/settings": "/c/x/compliance",
	} {
		if got := sectionOf(p); got != want {
			t.Errorf("sectionOf(%q) = %q, want %q", p, got, want)
		}
	}
}
