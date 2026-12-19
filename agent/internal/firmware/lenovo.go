package firmware

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// Lenovo's list of a machine type for a Windows (<type>_Win11.xml, over HTTPS; trial 43): each package's descriptor
// by its address and SHA-256. A descriptor gives its kind (3: a BIOS), its file (its name beside the descriptor, its
// SHA-256 as "CRC"), its commands, and the rules that say it applies (Dependencies: the BIOS's levels it updates, the
// Windows, its language...) and that it is installed already (DetectInstall: the BIOS's level it brings, the embedded
// controller's version), which are evaluated here as Lenovo's tools do. A rule this package can't evaluate (a
// registry value, a device, a file) is "unknown": a package applies only when its rules are true, and is an update
// only when they say it isn't installed and its version is newer than the BIOS's own. Its dependencies leave out the
// level it brings, so the package of a BIOS up to date is the one its DetectInstall says is installed.

// The largest list and descriptor read: far above Lenovo's (some kB).
const (
	MaxLenovoList = 16 << 20
	MaxDescriptor = 1 << 20
)

// maxLenovoBIOS is how many of a list's BIOS packages are read at most: a model has one or two (a Japanese
// keyboard's); a list with more is refused, not cut.
const maxLenovoBIOS = 8

type lenovoCatalog struct {
	XMLName  xml.Name `xml:"packages"`
	Packages []struct {
		Location string `xml:"location"`
		Category string `xml:"category"`
		Checksum struct {
			Type  string `xml:"type,attr"`
			Value string `xml:",chardata"`
		} `xml:"checksum"`
	} `xml:"package"`
}

type lenovoPackage struct {
	XMLName xml.Name `xml:"Package"`
	Version string   `xml:"version,attr"`
	Titles  []struct {
		ID   string `xml:"id,attr"`
		Text string `xml:",chardata"`
	} `xml:"Title>Desc"`
	Severity struct {
		Type string `xml:"type,attr"`
	} `xml:"Severity"`
	Kind struct {
		Type string `xml:"type,attr"`
	} `xml:"PackageType"`
	ReleaseDate   string `xml:"ReleaseDate"`
	Extract       string `xml:"ExtractCommand"`
	Install       string `xml:"Install>Cmdline"`
	DetectInstall rule   `xml:"DetectInstall"`
	Dependencies  rule   `xml:"Dependencies"`
	Installer     struct {
		Name string `xml:"Name"`
		CRC  string `xml:"CRC"`
		Size int64  `xml:"Size"`
	} `xml:"Files>Installer>File"`
}

// rule is a rule's element: And, Or, Not, or a test ("_Bios", "_OS"...) with its values.
type rule struct {
	XMLName xml.Name
	Text    string `xml:",chardata"`
	Rules   []rule `xml:",any"`
}

var lenovoImportance = map[string]string{"1": Critical, "2": Recommended, "3": Optional}

var (
	// lenovoFile is a file's name beside its descriptor
	lenovoFile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	// lenovoVersion is the version in a Lenovo's BIOS, after its level: "GLET99WW (2.53 )"
	lenovoVersion = regexp.MustCompile(`\(\s*([0-9][0-9.]*)\s*\)`)
)

// lenovoFound is a BIOS package read: its update, whether it applies (its dependencies), whether it would but for the
// BIOS's level, and whether it is installed.
type lenovoFound struct {
	u                          *Update
	applies, others, installed tri
}

// Lenovo reads Lenovo's list of the computer's machine type for its BIOS, each BIOS package's descriptor got by
// descriptor (from its address on Lenovo's host; checked here against the list's SHA-256): the newest that applies
// or is installed. A descriptor that can't be got, or isn't the list's, fails the whole (tried again later: a list
// changing as it is read); one that isn't a BIOS package's, or names no file, is left out.
func (c Computer) Lenovo(list io.Reader, descriptor func(url string) ([]byte, error)) (Result, error) {
	if c.Maker != Lenovo {
		return Result{}, fmt.Errorf("%w: not a Lenovo", ErrComputer)
	}
	var cat lenovoCatalog
	if err := xml.NewDecoder(capped(list, MaxLenovoList)).Decode(&cat); err != nil {
		return Result{}, fmt.Errorf("firmware: Lenovo's list: %w", err)
	}
	var found []lenovoFound
	read := 0
	for _, p := range cat.Packages {
		if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(p.Category)), "BIOS") {
			continue
		}
		url, sum := strings.TrimSpace(p.Location), hexOf(p.Checksum.Value, 32)
		if !strings.EqualFold(strings.TrimSpace(p.Checksum.Type), "sha256") || sum == "" || !onHost(url, lenovoHost) {
			continue
		}
		if read++; read > maxLenovoBIOS {
			return Result{}, fmt.Errorf("firmware: Lenovo's list has more than %d BIOS packages", maxLenovoBIOS)
		}
		b, err := descriptor(url)
		if err != nil {
			return Result{}, fmt.Errorf("firmware: Lenovo's descriptor %s: %w", url, err)
		}
		if len(b) > MaxDescriptor {
			return Result{}, fmt.Errorf("firmware: Lenovo's descriptor %s is larger than %d bytes", url, MaxDescriptor)
		}
		if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != sum {
			return Result{}, fmt.Errorf("firmware: Lenovo's descriptor %s isn't the list's (SHA-256)", url)
		}
		if f, ok := c.lenovoPackage(url, b); ok {
			found = append(found, f)
		}
	}
	var best *lenovoFound
	for i, f := range found {
		if f.applies != yes && (f.installed != yes || f.others != yes) {
			continue
		}
		if best == nil {
			best = &found[i]
			continue
		}
		// the newest; of one version, the one that applies (not only installed)
		if v := compareVersions(f.u.Version, best.u.Version); v > 0 || v == 0 && f.applies == yes && best.applies != yes {
			best = &found[i]
		}
	}
	if best == nil {
		return Result{}, nil
	}
	newer := best.installed == no
	if m := lenovoVersion.FindStringSubmatch(c.BIOS); m != nil && compareVersions(best.u.Version, m[1]) <= 0 {
		newer = false // never an older BIOS, whatever its rules say
	}
	return Result{Latest: best.u, Newer: newer}, nil
}

// lenovoPackage reads a descriptor: a BIOS package's, with its file, or not ok.
func (c Computer) lenovoPackage(url string, b []byte) (lenovoFound, bool) {
	var p lenovoPackage
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(label string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(label, "utf-8") {
			return input, nil
		}
		return nil, fmt.Errorf("in %q", label)
	}
	if d.Decode(&p) != nil || strings.TrimSpace(p.Kind.Type) != "3" {
		return lenovoFound{}, false
	}
	name := strings.TrimSpace(p.Installer.Name)
	u := &Update{
		Version:    strings.TrimSpace(p.Version),
		Importance: lenovoImportance[strings.TrimSpace(p.Severity.Type)],
		URL:        url[:strings.LastIndex(url, "/")+1] + name,
		Size:       p.Installer.Size,
		SHA256:     hexOf(p.Installer.CRC, 32),
		Extract:    strings.TrimSpace(p.Extract),
		Install:    strings.TrimSpace(p.Install),
	}
	if t, err := time.Parse(time.DateOnly, strings.TrimSpace(p.ReleaseDate)); err == nil {
		u.Released = t.Format(time.DateOnly)
	}
	for _, t := range p.Titles {
		if u.Name == "" || strings.EqualFold(t.ID, "EN") {
			u.Name = strings.TrimSpace(t.Text)
		}
	}
	if u.Version == "" || !lenovoFile.MatchString(name) || strings.Contains(name, "..") || u.SHA256 == "" ||
		!onHost(u.URL, lenovoHost) {
		return lenovoFound{}, false
	}
	return lenovoFound{
		u:         u,
		applies:   rules{c: c}.all(p.Dependencies.Rules),
		others:    rules{c: c, anyLevel: true}.all(p.Dependencies.Rules),
		installed: rules{c: c}.all(p.DetectInstall.Rules),
	}, true
}

// tri is a rule's value: no, unknown or yes, ordered so that And is the least of its rules and Or the most.
type tri int8

const (
	no tri = iota
	unknown
	yes
)

// rules evaluates a descriptor's rules for the computer; anyLevel: the BIOS's level taken as any (its other rules).
type rules struct {
	c        Computer
	anyLevel bool
}

// all is its rules together (And): yes for none.
func (e rules) all(rs []rule) tri {
	v := yes
	for _, r := range rs {
		v = min(v, e.eval(r))
	}
	return v
}

func (e rules) eval(r rule) tri {
	c := e.c
	switch r.XMLName.Local {
	case "And":
		return e.all(r.Rules)
	case "Or":
		v := no
		for _, s := range r.Rules {
			v = max(v, e.eval(s))
		}
		return v
	case "Not":
		if len(r.Rules) != 1 {
			return unknown // (Lenovo's have one: what more would mean isn't told)
		}
		return yes - e.eval(r.Rules[0])
	case "_Bios":
		if e.anyLevel {
			return yes
		}
		return anyOf(r, "Level", func(level string) (bool, error) { return globMatch(level, c.BIOS, true) })
	case "_EmbeddedControllerVersion":
		return anyOf(r, "Version", func(v string) (bool, error) { return versionIn(v, c.EC) })
	case "_OS":
		return anyOf(r, "OS", func(os string) (bool, error) {
			names := c.lenovoOS()
			if len(names) == 0 {
				return false, errRule
			}
			for _, name := range names {
				if ok, err := globMatch(os, name, false); ok || err != nil {
					return ok, err
				}
			}
			return false, nil
		})
	case "_OSLang":
		return anyOf(r, "Lang", func(lang string) (bool, error) {
			if c.Lang == "" {
				return false, errRule
			}
			return strings.EqualFold(lang, lenovoLang(c.Lang)), nil
		})
	case "_CPUAddressWidth":
		return anyOf(r, "AddressWidth", func(w string) (bool, error) {
			if c.Bits == 0 {
				return false, errRule
			}
			return w == fmt.Sprint(c.Bits), nil
		})
	}
	return unknown
}

// anyOf is whether any of a test's values (its elements named name) holds: unknown when one can't be told and none
// holds, or when the test has none.
func anyOf(r rule, name string, holds func(string) (bool, error)) tri {
	v, seen := no, false
	for _, s := range r.Rules {
		if s.XMLName.Local != name {
			return unknown // (a test's form this package doesn't know)
		}
		seen = true
		ok, err := holds(strings.TrimSpace(s.Text))
		switch {
		case err != nil:
			v = max(v, unknown)
		case ok:
			return yes
		}
	}
	if !seen {
		return unknown
	}
	return v
}

// lenovoOS is the computer's Windows as Lenovo's rules name it: WIN11, and with its edition WIN11-PRO, -ENT...
func (c Computer) lenovoOS() []string {
	if c.Major == 0 {
		return nil
	}
	base := fmt.Sprintf("WIN%d", c.Major)
	names := []string{base}
	e := strings.ToLower(c.Edition)
	switch {
	case strings.HasPrefix(e, "professional"):
		names = append(names, base+"-PRO")
	case strings.HasPrefix(e, "enterprise"):
		names = append(names, base+"-ENT")
	case strings.HasPrefix(e, "education"):
		names = append(names, base+"-EDU")
	case strings.HasPrefix(e, "core"):
		names = append(names, base+"-HOME")
	}
	return names
}

// lenovoLang is a language as Lenovo's rules name it: its ISO 639-1 code in capitals, Japanese's JP.
func lenovoLang(iso string) string {
	if strings.EqualFold(iso, "ja") {
		return "JP"
	}
	return strings.ToUpper(iso)
}

// globMatch is whether s is matched by a rule's pattern, any case: "*" (and ".*") any characters, "?" one, the rest
// itself; prefix: s only starting so (a BIOS's level, "GLET99WW" of "GLET99WW (2.53 )", as Lenovo's tools match it).
func globMatch(pattern, s string, prefix bool) (bool, error) {
	if s == "" {
		return false, errRule
	}
	q := regexp.QuoteMeta(strings.ReplaceAll(strings.TrimSpace(pattern), ".*", "*"))
	q = strings.NewReplacer(`\*`, `.*`, `\?`, `.`).Replace(q)
	if !prefix {
		q += `$`
	}
	re, err := regexp.Compile(`(?i)^` + q)
	if err != nil {
		return false, errRule
	}
	return re.MatchString(strings.TrimSpace(s)), nil
}

// versionIn is whether a version is in a rule's range: "1.13^" 1.13 or later, "^1.13" up to 1.13, "1.10^1.20"
// between them, "1.13" that one.
func versionIn(spec, v string) (bool, error) {
	if strings.TrimSpace(v) == "" {
		return false, errRule
	}
	from, to, ranged := strings.Cut(strings.TrimSpace(spec), "^")
	if !ranged {
		return compareVersions(v, from) == 0, nil
	}
	if from == "" && to == "" {
		return false, errRule
	}
	return (from == "" || compareVersions(v, from) >= 0) && (to == "" || compareVersions(v, to) <= 0), nil
}
