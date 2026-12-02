package pkglist

import (
	"errors"
	"testing"
)

// A version set in its line, the rest as it was; a line the edit can't follow, a package not listed, a bad version.
func TestSetVersion(t *testing.T) {
	list := "# Common\r\nvlc@3.0.20 !noupdate # pinned\r\n  7zip\n!signer=\"vlc maker\" firefox@latest | --params \"/NoDesktopShortcut\"\n"
	cases := []struct{ name, version, want string }{
		{"vlc", "3.0.21", "# Common\r\nvlc@3.0.21 !noupdate # pinned\r\n  7zip\n!signer=\"vlc maker\" firefox@latest | --params \"/NoDesktopShortcut\"\n"},
		{"7ZIP", "24.08", "# Common\r\nvlc@3.0.20 !noupdate # pinned\r\n  7zip@24.08\n!signer=\"vlc maker\" firefox@latest | --params \"/NoDesktopShortcut\"\n"},
		{"firefox", "133.0", "# Common\r\nvlc@3.0.20 !noupdate # pinned\r\n  7zip\n!signer=\"vlc maker\" firefox@133.0 | --params \"/NoDesktopShortcut\"\n"},
	}
	for _, c := range cases {
		got, err := SetVersion(list, c.name, c.version)
		if err != nil || got != c.want {
			t.Fatalf("%s: %q %v", c.name, got, err)
		}
	}
	// "vlc" inside the signer's quotes comes first on firefox's line: not taken
	got, err := SetVersion("!signer=\"vlc\" vlc|--x\n", "vlc", "1.0")
	if err != nil || got != "!signer=\"vlc\" vlc@1.0|--x\n" {
		t.Fatalf("past the signer: %q %v", got, err)
	}
	if _, err := SetVersion(list, "chrome", "1.0"); !errors.Is(err, ErrNotListed) {
		t.Fatalf("not listed: %v", err)
	}
	var le *Error
	if _, err := SetVersion(list, "vlc", "1.0 !noupdate"); !errors.As(err, &le) || le.Kind != "bad_version" {
		t.Fatalf("a bad version: %v", err)
	}
	if _, err := SetVersion("vlc@1\nvlc@2\n", "vlc", "3"); !errors.As(err, &le) || le.Kind != "duplicate" {
		t.Fatalf("a list that doesn't read: %v", err)
	}
	// A list starting with a BOM: its first line's package changed, the BOM kept; its line given without it
	if got, err := SetVersion("\ufeffvlc@1.0\n7zip\n", "vlc", "2.0"); err != nil || got != "\ufeffvlc@2.0\n7zip\n" {
		t.Fatalf("after a BOM: %q %v", got, err)
	}
	if got := Line("\ufeffvlc@1.0\n", "vlc"); got != "vlc@1.0" || !ValidVersion("1.0") || ValidVersion("1.0 x") {
		t.Fatalf("the line after a BOM: %q", got)
	}
	if got := Line(list, "FIREFOX"); got != "!signer=\"vlc maker\" firefox@latest | --params \"/NoDesktopShortcut\"" {
		t.Fatalf("the line: %q", got)
	}
	if got := Line(list, "vlc"); got != "vlc@3.0.20 !noupdate # pinned" || Line(list, "chrome") != "" {
		t.Fatalf("the line: %q", got)
	}
}
