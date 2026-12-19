// Package firmware finds a computer's BIOS update in its maker's catalog (v1.4, requirement 33, part 33a;
// docs/v1.4.md "Drivers and BIOS"): Dell's catalog of every model, Lenovo's list of a machine type with each package's
// descriptor, HP's reference of a platform and Windows version, at the addresses the makers' own tools read (trial
// 43), built in here: the server can't name another, nor a file on another host. Each finds the newest BIOS its
// catalog lists for the computer, and whether it is newer than the computer's own (Lenovo's: by the rules its
// descriptor gives). Downloading the catalogs, checking their makers' signatures and unpacking their cabinets is the
// agent's (winagent, with Windows' own functions); this package only reads what they hold, so it is tested anywhere.
package firmware

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The makers whose catalogs are read, as MakerOf gives them.
const (
	Dell   = "dell"
	Lenovo = "lenovo"
	HP     = "hp"
)

// The makers' hosts, the only ones a catalog's or an update's address may name.
const (
	dellHost   = "downloads.dell.com"
	lenovoHost = "download.lenovo.com"
	hpRefHost  = "hpia.hpcloud.hp.com"
	hpHost     = "ftp.hp.com"
)

// The importance of an update, from its catalog's own (Dell's criticality, Lenovo's severity, HP's release type).
const (
	Critical    = "critical"
	Recommended = "recommended"
	Optional    = "optional"
)

// Computer is what a catalog is matched with, read from Windows by the agent.
type Computer struct {
	Maker string // Dell, Lenovo or HP (MakerOf)
	Model string // Win32_ComputerSystem's Model: a Lenovo's machine type is its first four characters ("20AN00C1MS")
	SKU   string // Win32_ComputerSystem's SystemSKUNumber: a Dell's system id ("0816")
	Board string // Win32_BaseBoard's Product: an HP's platform ("8549")
	BIOS  string // Win32_BIOS's SMBIOSBIOSVersion: "1.41.0", "GLET99WW (2.53 )", "R70 Ver. 01.37.01"
	EC    string // a Lenovo's embedded controller: Win32_BIOS's EmbeddedControllerMajorVersion.MinorVersion ("1.13"); ""
	// when it has none (255.255)
	Windows
}

// Windows is the computer's Windows as the catalogs tell them apart.
type Windows struct {
	Major   int    // 10 or 11 (11 from build 22000)
	Edition string // its EditionID: "Professional", "Enterprise", "Education", "Core"...
	Version string // its DisplayVersion: "24H2"
	Lang    string // the system's language, ISO 639-1 ("en", "pl", "ja")
	Bits    int    // 64 (or 32)
}

// Update is a BIOS a catalog lists for a computer: what the inventory shows, and what the job bios-update (part 33d)
// downloads from its maker's host, checks and runs.
type Update struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Released   string `json:"released,omitempty"`   // YYYY-MM-DD
	Importance string `json:"importance,omitempty"` // Critical, Recommended or Optional
	URL        string `json:"url"`                  // HTTPS, on its maker's host
	Size       int64  `json:"size,omitempty"`
	SHA256     string `json:"sha256,omitempty"`  // lowercase hex; Dell's catalog has none
	MD5        string `json:"md5,omitempty"`     // lowercase hex; Dell's only
	Extract    string `json:"extract,omitempty"` // Lenovo's: the command that unpacks the file
	Install    string `json:"install,omitempty"` // the silent install, as the catalog gives it (Dell's: none)
}

// Result is what a catalog says of a computer's BIOS.
type Result struct {
	// Latest is the newest BIOS the catalog lists for the computer; nil: none (a model it doesn't list, or a Lenovo's
	// whose rules can't be told: its BIOS's level, its Windows' language unknown)
	Latest *Update
	// Newer is Latest newer than the computer's own: an update. A Dell's or an HP's BIOS whose version can't be read
	// is taken as older (the update shown, never installed by itself: the job is signed); a Lenovo's is by its rules,
	// never when its version, read, is the update's or newer.
	Newer bool
}

// ErrComputer is a computer a catalog can't be chosen for: its maker isn't Dell, Lenovo or HP, or what Windows gave of
// it isn't what the catalogs' addresses take.
var ErrComputer = errors.New("firmware: no maker's catalog for this computer")

// MakerOf is the maker whose catalog a computer's manufacturer (Win32_ComputerSystem's) is read in: Dell, Lenovo, HP,
// or "".
func MakerOf(manufacturer string) string {
	m := strings.ToUpper(strings.TrimSpace(manufacturer))
	switch {
	case strings.HasPrefix(m, "DELL"):
		return Dell
	case strings.HasPrefix(m, "LENOVO"):
		return Lenovo
	case m == "HP" || strings.HasPrefix(m, "HP ") || strings.HasPrefix(m, "HEWLETT"):
		return HP
	}
	return ""
}

var (
	machineType = regexp.MustCompile(`^[0-9A-Z]{4}$`)
	hpBoard     = regexp.MustCompile(`^[0-9A-F]{4}$`)
	hpVersion   = regexp.MustCompile(`^[0-9]{2}h[12]$`)
)

// CatalogURL is the address of the computer's catalog: Dell's of every model, Lenovo's of its machine type for its
// Windows, HP's reference of its platform for its Windows' version (a cabinet). ErrComputer when it has none.
func CatalogURL(c Computer) (string, error) {
	switch c.Maker {
	case Dell:
		return "https://" + dellHost + "/catalog/CatalogPC.cab", nil
	case Lenovo:
		t := strings.ToUpper(strings.TrimSpace(c.Model))
		if len(t) < 4 || !machineType.MatchString(t[:4]) || (c.Major != 10 && c.Major != 11) {
			return "", fmt.Errorf("%w: the model %q on Windows %d", ErrComputer, c.Model, c.Major)
		}
		return fmt.Sprintf("https://%s/catalog/%s_Win%d.xml", lenovoHost, t[:4], c.Major), nil
	case HP:
		b, v := strings.ToUpper(strings.TrimSpace(c.Board)), strings.ToLower(strings.TrimSpace(c.Version))
		if !hpBoard.MatchString(b) || !hpVersion.MatchString(v) || (c.Major != 10 && c.Major != 11) {
			return "", fmt.Errorf("%w: the platform %q on Windows %d %q", ErrComputer, c.Board, c.Major, c.Version)
		}
		return fmt.Sprintf("https://%s/ref/%s/%s_64_%d.0.%s.cab", hpRefHost, b, b, c.Major, v), nil
	}
	return "", fmt.Errorf("%w: the maker %q", ErrComputer, c.Maker)
}

// hpWindows10 is the versions of Windows 10 HP's references are named by, newest first: 20H2's is 2009, and the ones
// before it their numbers (checked on HP's host, 2026-12-19).
var hpWindows10 = []string{"22h2", "21h2", "21h1", "2009", "2004", "1909", "1903"}

// CatalogURLs is the addresses the computer's catalog is looked for at, in turn: CatalogURL's, and for an HP the
// references of the earlier versions of its Windows, newest first, down to the first of each (Windows 11's 21H2, all
// H2; Windows 10's as hpWindows10): a platform's reference for a newer version comes later, or never (an EliteBook 840
// G6 has none past 24H2), and its BIOS is the same. ErrComputer when it has none.
func CatalogURLs(c Computer) ([]string, error) {
	u, err := CatalogURL(c)
	if err != nil {
		return nil, err
	}
	urls := []string{u}
	if c.Maker != HP {
		return urls, nil
	}
	b, v := strings.ToUpper(strings.TrimSpace(c.Board)), strings.ToLower(strings.TrimSpace(c.Version))
	ref := func(v string) string {
		return fmt.Sprintf("https://%s/ref/%s/%s_64_%d.0.%s.cab", hpRefHost, b, b, c.Major, v)
	}
	if c.Major == 10 {
		if v == "20h2" {
			v = "2009"
			urls[0] = ref(v)
		}
		// after the computer's own; all of them after one they don't name (-1)
		for _, w := range hpWindows10[slices.Index(hpWindows10, v)+1:] {
			urls = append(urls, ref(w))
		}
		return urls, nil
	}
	year, _ := strconv.Atoi(v[:2]) // as CatalogURL took it: "24h2"
	for year--; year >= 21; year-- {
		urls = append(urls, ref(fmt.Sprintf("%02dh2", year)))
	}
	return urls, nil
}

// MaxCabinet is the largest cabinet the agent downloads: Dell's catalog's is 3 MB (2026), HP's references are tens of
// kB.
const MaxCabinet = 64 << 20

// Signers is the names a maker's cabinet (Dell's catalog, HP's references) may be signed by, as Windows gives its
// signer's certificate's subject name: the agent unpacks one only with Windows' check of its Authenticode signature
// passed and by one of them. None for Lenovo, whose list isn't a cabinet: its descriptors are checked against its
// hashes.
func Signers(maker string) []string {
	switch maker {
	case Dell:
		return []string{"Dell Technologies Inc.", "Dell Inc."}
	case HP:
		return []string{"HP Inc."}
	}
	return nil
}

// onHost is an address on its maker's host over HTTPS, its path without "..", a query, a fragment or an escape (a
// "%2e%2e" a server would read as "..").
func onHost(url, host string) bool {
	rest, ok := strings.CutPrefix(url, "https://"+host+"/")
	return ok && rest != "" && !strings.Contains(rest, "..") && !strings.ContainsAny(rest, "?#%\\ \t\r\n")
}

// errRule is a value this package can't tell (a Lenovo's rule).
var errRule = errors.New("unknown rule")

// errTooLarge is a catalog larger than its maker's could be.
var errTooLarge = errors.New("firmware: larger than a catalog is")

// capped is a reader that fails past limit bytes, not cut short.
func capped(r io.Reader, limit int64) io.Reader { return &cappedReader{r: r, left: limit} }

type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			return 0, errTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

// compareVersions orders two versions as the makers number them: by their runs of digits as numbers and of letters
// as text (any case), what separates them left out ("1.41.0" < "1.100.0", "A09" < "A12", "01.37.01" = "1.37.1"); a
// version with more runs after equal ones is the newer, and a run of digits newer than one of letters (Dell's
// numbers after its letters).
func compareVersions(a, b string) int {
	x, y := versionRuns(a), versionRuns(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		p, q := x[i], y[i]
		pd, qd := isDigit(p[0]), isDigit(q[0])
		switch {
		case pd && qd:
			p, q = strings.TrimLeft(p, "0"), strings.TrimLeft(q, "0") // as numbers, of any length
			if c := cmp.Compare(len(p), len(q)); c != 0 {
				return c
			}
			if c := strings.Compare(p, q); c != 0 {
				return c
			}
		case pd:
			return 1
		case qd:
			return -1
		default:
			if c := strings.Compare(strings.ToUpper(p), strings.ToUpper(q)); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(x) < len(y):
		return -1
	case len(x) > len(y):
		return 1
	}
	return 0
}

// versionRuns is a version's runs of digits and of letters, in order.
func versionRuns(v string) []string {
	var runs []string
	start, kind := -1, 0
	for i, r := range v + " " {
		k := 0
		switch {
		case r < 0x80 && isDigit(byte(r)):
			k = 1
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			k = 2
		}
		if k != kind && start >= 0 {
			runs = append(runs, v[start:i])
			start = -1
		}
		if k != 0 && start < 0 {
			start = i
		}
		kind = k
	}
	return runs
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// hexOf is a hash as lowercase hex, "" when it isn't one of the length given (in bytes).
func hexOf(s string, size int) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 2*size || strings.Trim(s, "0123456789abcdef") != "" {
		return ""
	}
	return s
}
