package firmware

import (
	"bufio"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Dell's catalog (CatalogPC.xml in CatalogPC.cab, signed by Dell; trial 43): one of every model, 58 MB of UTF-16, each
// update a SoftwareComponent with its path on downloads.dell.com, its MD5 (no SHA-256 anywhere in it), its version and
// the systems it is for by their system id (the SMBIOS's SKU). A model may have several BIOSes listed: the newest is
// taken.

type dellComponent struct {
	Path          string        `xml:"path,attr"`
	VendorVersion string        `xml:"vendorVersion,attr"`
	ReleaseDate   string        `xml:"releaseDate,attr"`
	HashMD5       string        `xml:"hashMD5,attr"`
	Size          int64         `xml:"size,attr"`
	Names         []dellDisplay `xml:"Name>Display"`
	Type          dellValue     `xml:"ComponentType"`
	Criticality   dellValue     `xml:"Criticality"`
	Models        []dellValue   `xml:"SupportedSystems>Brand>Model"`
}

type dellDisplay struct {
	Lang string `xml:"lang,attr"`
	Text string `xml:",chardata"`
}

type dellValue struct {
	Value    string `xml:"value,attr"`
	SystemID string `xml:"systemID,attr"`
}

// Dell's criticality: 1 recommended, 2 urgent, 3 optional, 4 urgent, a security fix.
var dellImportance = map[string]string{"1": Recommended, "2": Critical, "3": Optional, "4": Critical}

// MaxDellCatalog is the largest catalog of Dell's read: four times its size in 2026.
const MaxDellCatalog = 256 << 20

// Dell reads Dell's catalog (its XML, UTF-16 or UTF-8) for the computer's BIOS: the newest listed for its system id.
func (c Computer) Dell(catalog io.Reader) (Result, error) {
	sku := strings.TrimSpace(c.SKU)
	if c.Maker != Dell || sku == "" {
		return Result{}, fmt.Errorf("%w: a Dell's system id %q", ErrComputer, c.SKU)
	}
	d := xml.NewDecoder(utf8Of(capped(catalog, MaxDellCatalog)))
	d.CharsetReader = func(label string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(label, "utf-16") || strings.EqualFold(label, "utf-8") {
			return input, nil // (made UTF-8 already)
		}
		return nil, fmt.Errorf("firmware: Dell's catalog in %q", label)
	}
	var latest *Update
	seen := false
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Result{}, fmt.Errorf("firmware: Dell's catalog: %w", err)
		}
		se, ok := t.(xml.StartElement)
		if !ok {
			continue
		}
		if se.Name.Local == "Manifest" {
			seen = true
			continue
		}
		if se.Name.Local != "SoftwareComponent" {
			if err := d.Skip(); err != nil {
				return Result{}, fmt.Errorf("firmware: Dell's catalog: %w", err)
			}
			continue
		}
		var sc dellComponent
		if err := d.DecodeElement(&sc, &se); err != nil {
			return Result{}, fmt.Errorf("firmware: Dell's catalog: %w", err)
		}
		if sc.Type.Value != "BIOS" || !sc.listsSystem(sku) {
			continue
		}
		u, ok := sc.update()
		if ok && (latest == nil || compareVersions(u.Version, latest.Version) > 0) {
			latest = u
		}
	}
	if !seen {
		return Result{}, errors.New("firmware: Dell's catalog: no Manifest")
	}
	if latest == nil {
		return Result{}, nil
	}
	return Result{Latest: latest, Newer: compareVersions(latest.Version, strings.TrimSpace(c.BIOS)) > 0}, nil
}

func (sc dellComponent) listsSystem(sku string) bool {
	for _, m := range sc.Models {
		if strings.EqualFold(strings.TrimSpace(m.SystemID), sku) {
			return true
		}
	}
	return false
}

// update is the component as an update; not one when its path or version isn't one.
func (sc dellComponent) update() (*Update, bool) {
	u := &Update{
		Version:    strings.TrimSpace(sc.VendorVersion),
		Importance: dellImportance[sc.Criticality.Value],
		URL:        "https://" + dellHost + "/" + strings.TrimLeft(strings.TrimSpace(sc.Path), "/"),
		Size:       sc.Size,
		MD5:        hexOf(sc.HashMD5, 16),
	}
	if u.Version == "" || !onHost(u.URL, dellHost) || u.MD5 == "" {
		return nil, false
	}
	for _, n := range sc.Names {
		if u.Name == "" || n.Lang == "en" {
			u.Name = strings.TrimSpace(n.Text)
		}
	}
	// "Dell Latitude 5290/5490/5590 System BIOS,1.41.0,1.41.0", "DELL,SW,BIOS,LAT,E6410,A12,A12": without its versions
	if name, _, ok := strings.Cut(u.Name, ","+u.Version); ok {
		u.Name = name
	}
	if t, err := time.Parse("January 2, 2006", strings.TrimSpace(sc.ReleaseDate)); err == nil {
		u.Released = t.Format(time.DateOnly)
	}
	return u, true
}

// utf8Of is a text as UTF-8: one starting with UTF-16's byte order mark is decoded, any other read as it is.
func utf8Of(r io.Reader) io.Reader {
	br := bufio.NewReaderSize(r, 64<<10)
	bom, _ := br.Peek(2)
	switch {
	case len(bom) == 2 && bom[0] == 0xFF && bom[1] == 0xFE:
		br.Discard(2)
		return &utf16Reader{r: br, little: true}
	case len(bom) == 2 && bom[0] == 0xFE && bom[1] == 0xFF:
		br.Discard(2)
		return &utf16Reader{r: br}
	}
	return br
}

// utf16Reader decodes UTF-16 to UTF-8 as it is read, a buffer's worth at a time; a lone surrogate becomes U+FFFD.
type utf16Reader struct {
	r      *bufio.Reader
	little bool
	buf    []byte // decoded
	pos    int    // how much of buf was read
	high   rune   // a high surrogate waiting for its low one
	err    error
}

func (u *utf16Reader) Read(p []byte) (int, error) {
	if u.pos == len(u.buf) {
		u.buf, u.pos = u.buf[:0], 0
		for len(u.buf) < len(p) && u.err == nil {
			u.decode()
		}
	}
	n := copy(p, u.buf[u.pos:])
	u.pos += n
	if n == 0 {
		return 0, u.err
	}
	return n, nil
}

// decode decodes one UTF-16 unit into buf, or keeps the error that ends the text.
func (u *utf16Reader) decode() {
	var b [2]byte
	if _, err := io.ReadFull(u.r, b[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = errors.New("firmware: UTF-16 text of an odd length")
		}
		if u.high != 0 {
			u.buf = utf8.AppendRune(u.buf, utf8.RuneError)
			u.high = 0
		}
		u.err = err
		return
	}
	v := rune(b[0])<<8 | rune(b[1])
	if u.little {
		v = rune(b[1])<<8 | rune(b[0])
	}
	switch {
	case u.high != 0 && v >= 0xDC00 && v <= 0xDFFF:
		u.buf = utf8.AppendRune(u.buf, utf16.DecodeRune(u.high, v))
		u.high = 0
	case v >= 0xD800 && v <= 0xDBFF:
		if u.high != 0 {
			u.buf = utf8.AppendRune(u.buf, utf8.RuneError)
		}
		u.high = v
	default:
		if u.high != 0 {
			u.buf = utf8.AppendRune(u.buf, utf8.RuneError)
			u.high = 0
		}
		if v >= 0xDC00 && v <= 0xDFFF {
			v = utf8.RuneError
		}
		u.buf = utf8.AppendRune(u.buf, v)
	}
}
