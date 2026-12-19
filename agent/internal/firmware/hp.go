package firmware

import (
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// HP's reference (<platform>_64_<Windows>.xml in its cabinet, signed by HP; trial 43): one model's updates for one
// Windows version, the current ones in ImagePal's Solutions (those they replaced in Solutions-Superseded, left out),
// each with its address on ftp.hp.com, MD5 and SHA-256, size and silent command. Its BIOS is in the category "BIOS -
// System Firmware" ("BIOS" in older ones), its version as the BIOS gives its own after its family ("R70 Ver.
// 01.37.01").

type hpReference struct {
	XMLName xml.Name       `xml:"ImagePal"`
	Updates []hpUpdateInfo `xml:"Solutions>UpdateInfo"`
}

type hpUpdateInfo struct {
	Name          string `xml:"Name"`
	Category      string `xml:"Category"`
	Version       string `xml:"Version"`
	ReleaseType   string `xml:"ReleaseType"`
	SilentInstall string `xml:"SilentInstall"`
	URL           string `xml:"Url"`
	SHA256        string `xml:"SHA256"`
	Size          int64  `xml:"Size"`
	DateReleased  string `xml:"DateReleased"`
	Family        string `xml:"DetailFileInformation>BiosDetail>BiosFamily"`
}

// hpSoftPaqs is where HP's updates are.
const hpSoftPaqs = "https://" + hpHost + "/pub/softpaq/"

var hpImportance = map[string]string{"critical": Critical, "recommended": Recommended, "routine": Optional}

// hpBIOS is an HP's own BIOS version: its family, then its version ("R70 Ver. 01.37.01").
var hpBIOS = regexp.MustCompile(`(?i)^\s*([0-9A-Z]+)\s+Ver\.\s*([0-9][0-9.]*)\s*$`)

// MaxHPReference is the largest reference of HP's read: far above its (some MB).
const MaxHPReference = 64 << 20

// HP reads HP's reference of the computer's platform (its XML) for its BIOS: the newest listed of its BIOS's family.
func (c Computer) HP(reference io.Reader) (Result, error) {
	if c.Maker != HP {
		return Result{}, fmt.Errorf("%w: not an HP", ErrComputer)
	}
	var ref hpReference
	d := xml.NewDecoder(capped(reference, MaxHPReference))
	d.CharsetReader = func(label string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(label, "utf-8") {
			return input, nil
		}
		return nil, fmt.Errorf("firmware: HP's reference in %q", label)
	}
	if err := d.Decode(&ref); err != nil {
		return Result{}, fmt.Errorf("firmware: HP's reference: %w", err)
	}
	family, version := "", strings.TrimSpace(c.BIOS) // (another form than "R70 Ver. 01.37.01": compared whole)
	if m := hpBIOS.FindStringSubmatch(c.BIOS); m != nil {
		family, version = m[1], m[2]
	}
	var latest *Update
	families := map[string]bool{}
	for _, ui := range ref.Updates {
		cat := strings.ToUpper(strings.TrimSpace(ui.Category))
		if cat != "BIOS" && !strings.HasPrefix(cat, "BIOS -") {
			continue
		}
		// another family's BIOS (a reference listing two) isn't this one's
		if f := strings.TrimSpace(ui.Family); f != "" && family != "" && !strings.EqualFold(f, family) {
			continue
		}
		u := &Update{
			Name:       strings.TrimSpace(ui.Name),
			Version:    strings.TrimSpace(ui.Version),
			Importance: hpImportance[strings.ToLower(strings.TrimSpace(ui.ReleaseType))],
			URL:        "https://" + strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(ui.URL), "https://"), "http://"),
			Size:       ui.Size,
			SHA256:     hexOf(ui.SHA256, 32),
			Install:    strings.TrimSpace(ui.SilentInstall),
		}
		if t, err := time.Parse(time.DateOnly, strings.TrimSpace(ui.DateReleased)); err == nil {
			u.Released = t.Format(time.DateOnly)
		}
		if u.Version == "" || u.SHA256 == "" || !onHost(u.URL, hpHost) || !strings.HasPrefix(u.URL, hpSoftPaqs) {
			continue
		}
		families[strings.ToUpper(strings.TrimSpace(ui.Family))] = true
		if latest == nil || compareVersions(u.Version, latest.Version) > 0 {
			latest = u
		}
	}
	// a BIOS whose family can't be read, the reference listing two: which is its own can't be told
	if latest == nil || family == "" && len(families) > 1 {
		return Result{}, nil
	}
	// a BIOS whose version can't be read is taken as older: the update shown, never installed by itself (33d's job)
	return Result{Latest: latest, Newer: version == "" || compareVersions(latest.Version, version) > 0}, nil
}
