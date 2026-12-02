package library

// The ready list of packages (requirement 41, docs/v1.1.md): Chocolatey packages wmanager suggests, which an
// administrator adds to the common list or a group's in the panel. Nothing is installed anywhere until a list names
// it. Each line carries the flags the package needs: !noupdate for a program that updates itself (its package lags
// behind, and choco would fight its own updates).

// Package is a package of the catalog: its Chocolatey id, its name, the line a list takes, and its kind.
type Package struct {
	ID, Name, Line, Kind string
}

// The kinds, in the panel's order.
var Kinds = []string{"browser", "office", "pdf", "mail", "media", "archive", "remote", "security", "tools"}

var packages = []Package{
	{"googlechrome", "Google Chrome", "googlechrome !noupdate", "browser"},
	{"firefox", "Mozilla Firefox", "firefox !noupdate", "browser"},
	{"libreoffice-fresh", "LibreOffice", "libreoffice-fresh", "office"},
	{"adobereader", "Adobe Acrobat Reader", "adobereader !noupdate", "pdf"},
	{"sumatrapdf", "SumatraPDF", "sumatrapdf", "pdf"},
	{"thunderbird", "Mozilla Thunderbird", "thunderbird !noupdate", "mail"},
	{"vlc", "VLC media player", "vlc", "media"},
	{"7zip", "7-Zip", "7zip", "archive"},
	{"rustdesk", "RustDesk", "rustdesk", "remote"},
	{"keepassxc", "KeePassXC", "keepassxc", "security"},
	{"notepadplusplus", "Notepad++", "notepadplusplus", "tools"},
	{"greenshot", "Greenshot", "greenshot", "tools"},
	{"paint.net", "Paint.NET", "paint.net", "tools"},
	{"irfanview", "IrfanView", "irfanview", "tools"},
}

// Packages is the catalog, by kind in Kinds' order, then by name.
func Packages() []Package { return append([]Package(nil), packages...) }

// PackageOf is the catalog's package of that id.
func PackageOf(id string) (Package, bool) {
	for _, p := range packages {
		if p.ID == id {
			return p, true
		}
	}
	return Package{}, false
}
