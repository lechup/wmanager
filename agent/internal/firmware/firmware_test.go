package firmware

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestMakerOf(t *testing.T) {
	for in, want := range map[string]string{
		"Dell Inc.": Dell, "LENOVO": Lenovo, " Lenovo ": Lenovo, "HP": HP, "Hewlett-Packard": HP, "HP Inc.": HP,
		"HPE": "", "Micro-Star International Co., Ltd.": "", "QEMU": "", "": "",
	} {
		if got := MakerOf(in); got != want {
			t.Errorf("MakerOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCatalogURL(t *testing.T) {
	win11 := Windows{Major: 11, Version: "24H2"}
	for _, tc := range []struct {
		c    Computer
		want string
	}{
		{Computer{Maker: Dell}, "https://downloads.dell.com/catalog/CatalogPC.cab"},
		{Computer{Maker: Lenovo, Model: "20an00c1ms", Windows: win11}, "https://download.lenovo.com/catalog/20AN_Win11.xml"},
		{Computer{Maker: Lenovo, Model: "20AN", Windows: Windows{Major: 10}}, "https://download.lenovo.com/catalog/20AN_Win10.xml"},
		{Computer{Maker: HP, Board: "8549", Windows: win11}, "https://hpia.hpcloud.hp.com/ref/8549/8549_64_11.0.24h2.cab"},
		{Computer{Maker: HP, Board: "83b2", Windows: Windows{Major: 10, Version: "22H2"}}, "https://hpia.hpcloud.hp.com/ref/83B2/83B2_64_10.0.22h2.cab"},
	} {
		got, err := CatalogURL(tc.c)
		if err != nil || got != tc.want {
			t.Errorf("CatalogURL(%+v) = %q, %v; want %q", tc.c, got, err, tc.want)
		}
	}
	// what Windows gives never reaches the address unchecked
	for _, c := range []Computer{
		{Maker: ""}, {Maker: "msi"},
		{Maker: Lenovo, Model: "20A", Windows: win11}, {Maker: Lenovo, Model: "../x", Windows: win11},
		{Maker: Lenovo, Model: "20AN", Windows: Windows{Major: 8}},
		{Maker: HP, Board: "8549/..", Windows: win11}, {Maker: HP, Board: "854", Windows: win11},
		{Maker: HP, Board: "8549", Windows: Windows{Major: 11, Version: "24h2?x"}},
		{Maker: HP, Board: "8549", Windows: Windows{Major: 11}},
	} {
		if got, err := CatalogURL(c); !errors.Is(err, ErrComputer) {
			t.Errorf("CatalogURL(%+v) = %q, %v; want ErrComputer", c, got, err)
		}
	}
}

func TestCatalogURLs(t *testing.T) {
	ref := func(v string) string { return "https://hpia.hpcloud.hp.com/ref/8549/8549_64_11.0." + v + ".cab" }
	hp := Computer{Maker: HP, Board: "8549", Windows: Windows{Major: 11, Version: "26H2"}}
	if got, err := CatalogURLs(hp); err != nil ||
		!slices.Equal(got, []string{ref("26h2"), ref("25h2"), ref("24h2"), ref("23h2"), ref("22h2"), ref("21h2")}) {
		t.Errorf("HP: %q, %v", got, err)
	}
	hp.Version = "21H2"
	if got, err := CatalogURLs(hp); err != nil || !slices.Equal(got, []string{ref("21h2")}) {
		t.Errorf("HP, the first: %q, %v", got, err)
	}
	ten := func(v string) string { return "https://hpia.hpcloud.hp.com/ref/8549/8549_64_10.0." + v + ".cab" }
	hp.Major, hp.Version = 10, "22H2"
	if got, err := CatalogURLs(hp); err != nil || !slices.Equal(got, []string{ten("22h2"), ten("21h2"), ten("21h1"), ten("2009"),
		ten("2004"), ten("1909"), ten("1903")}) {
		t.Errorf("HP, Windows 10: %q, %v", got, err)
	}
	hp.Version = "20H2"
	if got, err := CatalogURLs(hp); err != nil || !slices.Equal(got, []string{ten("2009"), ten("2004"), ten("1909"), ten("1903")}) {
		t.Errorf("HP, Windows 10 20H2: %q, %v", got, err)
	}
	hp.Version = "23H2" // none HP names
	if got, err := CatalogURLs(hp); err != nil || len(got) != 8 || got[0] != ten("23h2") || got[1] != ten("22h2") {
		t.Errorf("HP, Windows 10 after them: %q, %v", got, err)
	}
	dell := Computer{Maker: Dell}
	if got, err := CatalogURLs(dell); err != nil || len(got) != 1 {
		t.Errorf("Dell: %q, %v", got, err)
	}
	if got, err := CatalogURLs(Computer{Maker: Lenovo, Model: "x"}); !errors.Is(err, ErrComputer) || got != nil {
		t.Errorf("a model unread: %q, %v", got, err)
	}
	if Signers(Lenovo) != nil || !slices.Contains(Signers(Dell), "Dell Technologies Inc.") || !slices.Equal(Signers(HP), []string{"HP Inc."}) {
		t.Error("signers")
	}
}

func TestOnHost(t *testing.T) {
	for url, want := range map[string]bool{
		"https://ftp.hp.com/pub/softpaq/sp1.exe": true, "http://ftp.hp.com/pub/softpaq/sp1.exe": false,
		"https://ftp.hp.com.evil/pub/sp1.exe": false, "https://ftp.hp.com/": false, "https://ftp.hp.com/a/../b.exe": false,
		"https://ftp.hp.com/a.exe?x=1": false, "https://ftp.hp.com/a.exe#x": false, "https://ftp.hp.com/%2e%2e/a.exe": false,
		"https://ftp.hp.com/a\\b.exe": false, "https://ftp.hp.com/a b.exe": false, "https://ftp.hp.com/a\nb.exe": false,
	} {
		if got := onHost(url, hpHost); got != want {
			t.Errorf("onHost(%q) = %v", url, got)
		}
	}
}

func TestCapped(t *testing.T) {
	if b, err := io.ReadAll(capped(strings.NewReader("12345"), 5)); err != nil || string(b) != "12345" {
		t.Errorf("at its limit: %q, %v", b, err)
	}
	if _, err := io.ReadAll(capped(strings.NewReader("123456"), 5)); !errors.Is(err, errTooLarge) {
		t.Errorf("past its limit: %v", err)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.41.0", "1.41.0", 0}, {"1.38.0", "1.41.0", -1}, {"1.100.0", "1.41.0", 1}, {"01.37.01", "1.37.1", 0},
		{"A09", "A12", -1}, {"a12", "A12", 0}, {"A12", "1.0.0", -1}, {"1.2", "1.2.1", -1}, {"2.56", "2.53", 1},
		{"99999999999999999999999.1", "99999999999999999999998.9", 1}, {"", "1.0", -1}, {"", "", 0},
	} {
		if got := compareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		if got := compareVersions(tc.b, tc.a); got != -tc.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tc.b, tc.a, got, -tc.want)
		}
	}
}

// Dell's catalog as Dell writes it (its elements' form; the values made up): a driver, the computer's two BIOSes,
// another model's, and BIOSes that must never be taken, numbered higher.
const dellCatalog = `<?xml version="1.0" encoding="utf-16"?>
<Manifest baseLocation="downloads.dell.com" version="26.06.12">
  <InventoryComponent path="FOLDER1/1/InvColPC.exe" />
  <SoftwareComponent path="FOLDER2/4/Driver_0816.EXE" vendorVersion="9.9.9" hashMD5="6ca1a71bbaa8a53f3509858d3b39033f" size="1" releaseDate="March 31, 2026">
    <Name><Display lang="en"><![CDATA[A driver,9.9.9,A00]]></Display></Name>
    <ComponentType value="DRVR"><Display lang="en"><![CDATA[Driver]]></Display></ComponentType>
    <SupportedSystems><Brand key="4" prefix="LAT"><Model systemID="0816"><Display lang="en"><![CDATA[5490]]></Display></Model></Brand></SupportedSystems>
  </SoftwareComponent>
  <SoftwareComponent path="FOLDER4/1/Latitude_5X90_1.41.0.exe" vendorVersion="1.41.0" hashMD5="03BF03C45A082609402D802B6C32105E" size="13662488" releaseDate="June 12, 2025">
    <Name><Display lang="de"><![CDATA[Dell Latitude 5290/5490/5590 System-BIOS 😀,1.41.0,1.41.0]]></Display><Display lang="en"><![CDATA[Dell Latitude 5290/5490/5590 System BIOS 😀,1.41.0,1.41.0]]></Display></Name>
    <ComponentType value="BIOS"><Display lang="en"><![CDATA[BIOS]]></Display></ComponentType>
    <Criticality value="2"><Display lang="en"><![CDATA[Urgent]]></Display></Criticality>
    <SupportedSystems><Brand key="4" prefix="LAT"><Model systemID="0815" /><Model systemID="0816" /><Model systemID="0817" /></Brand></SupportedSystems>
  </SoftwareComponent>
  <SoftwareComponent path="FOLDER3/1/Latitude_5X90_1.38.0.exe" vendorVersion="1.38.0" hashMD5="11111111111111111111111111111111" size="13000000" releaseDate="January 10, 2025">
    <Name><Display lang="en"><![CDATA[Dell Latitude 5290/5490/5590 System BIOS,1.38.0,1.38.0]]></Display></Name>
    <ComponentType value="BIOS"><Display lang="en"><![CDATA[BIOS]]></Display></ComponentType>
    <Criticality value="1"><Display lang="en"><![CDATA[Recommended]]></Display></Criticality>
    <SupportedSystems><Brand key="4" prefix="LAT"><Model systemID="0816" /></Brand></SupportedSystems>
  </SoftwareComponent>
  <SoftwareComponent path="../evil/Latitude_9.9.9.exe" vendorVersion="9.9.9" hashMD5="22222222222222222222222222222222" size="1">
    <ComponentType value="BIOS" />
    <SupportedSystems><Brand><Model systemID="0816" /></Brand></SupportedSystems>
  </SoftwareComponent>
  <SoftwareComponent path="FOLDER5/1/Latitude_9.9.8.exe" vendorVersion="9.9.8" hashMD5="not an md5" size="1">
    <ComponentType value="BIOS" />
    <SupportedSystems><Brand><Model systemID="0816" /></Brand></SupportedSystems>
  </SoftwareComponent>
  <SoftwareComponent path="FOLDER6/1/OptiPlex_A12.exe" vendorVersion="A12" hashMD5="33333333333333333333333333333333" size="2" releaseDate="April 01, 2013">
    <Name><Display lang="en"><![CDATA[DELL,SW,BIOS,OPT,790,A12,A12,A12]]></Display></Name>
    <ComponentType value="BIOS" />
    <Criticality value="3" />
    <SupportedSystems><Brand><Model systemID="04AD" /></Brand></SupportedSystems>
  </SoftwareComponent>
</Manifest>
`

// utf16Of is a text in UTF-16 with its byte order mark, as Dell writes its catalog.
func utf16Of(s string, little bool) string {
	var b strings.Builder
	put := func(u uint16) {
		if little {
			b.WriteByte(byte(u))
			b.WriteByte(byte(u >> 8))
		} else {
			b.WriteByte(byte(u >> 8))
			b.WriteByte(byte(u))
		}
	}
	put(0xFEFF)
	for _, u := range utf16.Encode([]rune(s)) {
		put(u)
	}
	return b.String()
}

func TestDell(t *testing.T) {
	latitude := Computer{Maker: Dell, SKU: "0816", BIOS: "1.38.0"}
	want := Update{
		Name: "Dell Latitude 5290/5490/5590 System BIOS 😀", Version: "1.41.0", Released: "2025-06-12", Importance: Critical,
		URL: "https://downloads.dell.com/FOLDER4/1/Latitude_5X90_1.41.0.exe", Size: 13662488,
		MD5: "03bf03c45a082609402d802b6c32105e",
	}
	for name, catalog := range map[string]string{
		"UTF-16LE": utf16Of(dellCatalog, true), "UTF-16BE": utf16Of(dellCatalog, false),
		"UTF-8": strings.Replace(dellCatalog, `encoding="utf-16"`, `encoding="utf-8"`, 1),
	} {
		r, err := latitude.Dell(strings.NewReader(catalog))
		if err != nil || r.Latest == nil || *r.Latest != want || !r.Newer {
			t.Fatalf("%s: Dell = %+v, %v; want %+v, newer", name, r.Latest, err, want)
		}
	}
	catalog := utf16Of(dellCatalog, true)
	for _, tc := range []struct {
		c       Computer
		version string
		newer   bool
	}{
		{Computer{Maker: Dell, SKU: "0816", BIOS: "1.41.0"}, "1.41.0", false},
		{Computer{Maker: Dell, SKU: "0816", BIOS: "1.100.0"}, "1.41.0", false},
		{Computer{Maker: Dell, SKU: " 0815 ", BIOS: "1.2.3"}, "1.41.0", true},
		{Computer{Maker: Dell, SKU: "04ad", BIOS: "A09"}, "A12", true},
		{Computer{Maker: Dell, SKU: "04AD", BIOS: "A12"}, "A12", false},
	} {
		r, err := tc.c.Dell(strings.NewReader(catalog))
		if err != nil || r.Latest == nil || r.Latest.Version != tc.version || r.Newer != tc.newer {
			t.Errorf("%+v: Dell = %+v, %v; want %s, newer %v", tc.c, r, err, tc.version, tc.newer)
		}
	}
	if r, err := (Computer{Maker: Dell, SKU: "04AD"}).Dell(strings.NewReader(catalog)); err != nil || r.Latest.Importance != Optional ||
		r.Latest.Name != "DELL,SW,BIOS,OPT,790" || r.Latest.Released != "2013-04-01" {
		t.Errorf("OptiPlex: %+v, %v", r.Latest, err)
	}
	// a model the catalog doesn't list
	if r, err := (Computer{Maker: Dell, SKU: "0999", BIOS: "1.0.0"}).Dell(strings.NewReader(catalog)); err != nil || r.Latest != nil || r.Newer {
		t.Errorf("a model not listed: %+v, %v", r, err)
	}
	for name, c := range map[string]Computer{"not a Dell": {Maker: HP, SKU: "0816"}, "no system id": {Maker: Dell}} {
		if _, err := c.Dell(strings.NewReader(catalog)); !errors.Is(err, ErrComputer) {
			t.Errorf("%s: %v, want ErrComputer", name, err)
		}
	}
	for name, bad := range map[string]string{
		"no Manifest":  utf16Of(`<?xml version="1.0" encoding="utf-16"?><Other />`, true),
		"broken":       utf16Of(dellCatalog[:2000], true),
		"odd length":   utf16Of(dellCatalog, true) + "x",
		"another code": strings.Replace(dellCatalog, `encoding="utf-16"`, `encoding="iso-8859-2"`, 1),
	} {
		if _, err := latitude.Dell(strings.NewReader(bad)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestUTF16Reader(t *testing.T) {
	// lone surrogates become U+FFFD, a pair its character; read in small pieces, what is left is kept for the next
	in := string([]byte{0xFF, 0xFE, 'a', 0, 0x00, 0xD8, 'b', 0, 0x00, 0xDC, 0x3D, 0xD8, 0x00, 0xDE, 0x00, 0xD8})
	r := utf8Of(strings.NewReader(in))
	var got []byte
	buf := make([]byte, 3)
	for {
		n, err := r.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			if err != io.EOF {
				t.Fatal(err)
			}
			break
		}
	}
	if want := "a\uFFFDb\uFFFD😀\uFFFD"; string(got) != want {
		t.Errorf("decoded %q, want %q", got, want)
	}
	// without a byte order mark: read as it is
	if b, err := io.ReadAll(utf8Of(strings.NewReader("<a>ż</a>"))); err != nil || string(b) != "<a>ż</a>" {
		t.Errorf("UTF-8: %q, %v", b, err)
	}
	if b, err := io.ReadAll(utf8Of(strings.NewReader(""))); err != nil || len(b) != 0 {
		t.Errorf("nothing: %q, %v", b, err)
	}
}

// HP's reference as HP writes it (its elements' form; the values made up): a driver, the BIOS of the computer's
// family, another family's numbered higher, one on another host, and an older one replaced.
const hpReferenceXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ImagePal>
  <Version>3</Version>
  <SystemInfo><System><SystemID>8549</SystemID><BiosVersion2>R70 Ver. 01.37.01</BiosVersion2><Solutions><UpdateInfo IdRef="sp175875" /></Solutions></System></SystemInfo>
  <Solutions>
    <UpdateInfo ColId="COL1" ItemId="ob-1">
      <Id>sp100000</Id><Name>Realtek Audio Driver</Name><Category>Driver - Audio</Category><Version>9.9.9</Version>
      <Url>ftp.hp.com/pub/softpaq/sp100000.exe</Url><SHA256>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</SHA256>
    </UpdateInfo>
    <UpdateInfo Supersedes="sp174025" ColId="COL91900" ItemId="ob-372144-1">
      <Id>sp175875</Id>
      <Name>HP BIOS and System Firmware (R70)</Name>
      <Category>BIOS - System Firmware</Category>
      <Version>01.37.01</Version>
      <Vendor>HP</Vendor>
      <ReleaseType>Critical</ReleaseType>
      <SilentInstall>"HpFirmwareUpdRec.exe" -r -b -s</SilentInstall>
      <Url>ftp.hp.com/pub/softpaq/sp175501-176000/sp175875.exe</Url>
      <MD5>22C559FB04BE6F0F0FB18958FD1E7145</MD5>
      <SHA256>5B6D0DF5CBC163DC384BEBB172FE34C56D6E3B11AA25CB4A494171E21C1E6E76</SHA256>
      <Size>21768288</Size>
      <DateReleased>2026-12-11</DateReleased>
      <DetailFileInformation><BiosDetail><BinFile>R70_013701.bin</BinFile><BiosFamily>R70</BiosFamily><BiosVersion>01.37.01</BiosVersion></BiosDetail></DetailFileInformation>
    </UpdateInfo>
    <UpdateInfo>
      <Name>HP BIOS and System Firmware (R70)</Name><Category>BIOS - System Firmware</Category><Version>01.30.00</Version>
      <Url>ftp.hp.com/pub/softpaq/sp170000.exe</Url><SHA256>EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE</SHA256>
      <DetailFileInformation><BiosDetail><BiosFamily>R70</BiosFamily></BiosDetail></DetailFileInformation>
    </UpdateInfo>
    <UpdateInfo>
      <Name>HP BIOS outside its SoftPaqs</Name><Category>BIOS</Category><Version>01.98.00</Version>
      <Url>ftp.hp.com/pub/other/sp199996.exe</Url><SHA256>FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF</SHA256>
    </UpdateInfo>
    <UpdateInfo>
      <Name>HP BIOS escaped</Name><Category>BIOS</Category><Version>01.97.00</Version>
      <Url>ftp.hp.com/pub/softpaq/%2e%2e/%2e%2e/sp199995.exe</Url><SHA256>FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF</SHA256>
    </UpdateInfo>
    <UpdateInfo>
      <Name>HP BIOS and System Firmware (S70)</Name><Category>BIOS - System Firmware</Category><Version>01.90.00</Version>
      <Url>ftp.hp.com/pub/softpaq/sp199999.exe</Url><SHA256>BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB</SHA256>
      <DetailFileInformation><BiosDetail><BiosFamily>S70</BiosFamily></BiosDetail></DetailFileInformation>
    </UpdateInfo>
    <UpdateInfo>
      <Name>HP BIOS elsewhere</Name><Category>BIOS</Category><Version>01.95.00</Version>
      <Url>evil.example/pub/softpaq/sp199998.exe</Url><SHA256>CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC</SHA256>
    </UpdateInfo>
    <UpdateInfo>
      <Name>HP BIOS without a hash</Name><Category>BIOS</Category><Version>01.96.00</Version>
      <Url>ftp.hp.com/pub/softpaq/sp199997.exe</Url>
    </UpdateInfo>
  </Solutions>
  <Solutions-Superseded>
    <UpdateInfo>
      <Name>HP BIOS and System Firmware (R70)</Name><Category>BIOS</Category><Version>01.99.00</Version>
      <Url>ftp.hp.com/pub/softpaq/sp151311.exe</Url><SHA256>DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD</SHA256>
    </UpdateInfo>
  </Solutions-Superseded>
</ImagePal>
`

func TestHP(t *testing.T) {
	want := Update{
		Name: "HP BIOS and System Firmware (R70)", Version: "01.37.01", Released: "2026-12-11", Importance: Critical,
		URL: "https://ftp.hp.com/pub/softpaq/sp175501-176000/sp175875.exe", Size: 21768288,
		SHA256: "5b6d0df5cbc163dc384bebb172fe34c56d6e3b11aa25cb4a494171e21c1e6e76", Install: `"HpFirmwareUpdRec.exe" -r -b -s`,
	}
	for _, tc := range []struct {
		bios  string
		newer bool
	}{
		{"R70 Ver. 01.30.00", true}, {"R70 Ver. 01.37.01", false}, {"r70 ver. 01.38.00", false},
	} {
		r, err := (Computer{Maker: HP, Board: "8549", BIOS: tc.bios}).HP(strings.NewReader(hpReferenceXML))
		if err != nil || r.Latest == nil || *r.Latest != want || r.Newer != tc.newer {
			t.Errorf("BIOS %q: HP = %+v, %v, newer %v; want %+v, newer %v", tc.bios, r.Latest, err, r.Newer, want, tc.newer)
		}
	}
	// a BIOS that can't be read: of two families, none taken; of one, its newest, shown as newer
	for _, bios := range []string{"", "something"} {
		if r, err := (Computer{Maker: HP, BIOS: bios}).HP(strings.NewReader(hpReferenceXML)); err != nil || r.Latest != nil || r.Newer {
			t.Errorf("BIOS %q, two families: %+v, %v", bios, r.Latest, err)
		}
		one := strings.Replace(hpReferenceXML, "<BiosFamily>S70</BiosFamily>", "<BiosFamily>R70</BiosFamily>", 1)
		if r, err := (Computer{Maker: HP, BIOS: bios}).HP(strings.NewReader(one)); err != nil || r.Latest == nil || r.Latest.Version != "01.90.00" || !r.Newer {
			t.Errorf("BIOS %q, one family: %+v, %v", bios, r.Latest, err)
		}
	}
	// an address with its scheme; a date in another form left out
	withScheme := strings.Replace(hpReferenceXML, "<Url>ftp.hp.com/pub/softpaq/sp175501", "<Url>https://ftp.hp.com/pub/softpaq/sp175501", 1)
	withScheme = strings.Replace(withScheme, "<DateReleased>2026-12-11", "<DateReleased>12/11/2026", 1)
	if r, err := (Computer{Maker: HP, BIOS: "R70 Ver. 01.30.00"}).HP(strings.NewReader(withScheme)); err != nil || r.Latest == nil ||
		r.Latest.URL != want.URL || r.Latest.Released != "" {
		t.Errorf("an address with its scheme: %+v, %v", r.Latest, err)
	}
	// a BIOS in another form than "R70 Ver. ...": compared whole
	oneFamily := strings.Replace(hpReferenceXML, "<BiosFamily>S70</BiosFamily>", "<BiosFamily>R70</BiosFamily>", 1)
	if r, err := (Computer{Maker: HP, BIOS: "01.90.00"}).HP(strings.NewReader(oneFamily)); err != nil || r.Latest == nil || r.Newer {
		t.Errorf("a BIOS in another form: %+v, %v", r, err)
	}
	// another family's BIOS, the reference listing it
	if r, err := (Computer{Maker: HP, BIOS: "S70 Ver. 01.10.00"}).HP(strings.NewReader(hpReferenceXML)); err != nil || r.Latest.Version != "01.90.00" || !r.Newer {
		t.Errorf("S70: %+v, %v", r.Latest, err)
	}
	none := strings.Replace(hpReferenceXML, "<Category>BIOS - System Firmware</Category>", "<Category>Firmware</Category>", -1)
	none = strings.Replace(none, "<Category>BIOS</Category>", "<Category>Firmware</Category>", -1)
	if r, err := (Computer{Maker: HP, BIOS: "R70 Ver. 01.30.00"}).HP(strings.NewReader(none)); err != nil || r.Latest != nil || r.Newer {
		t.Errorf("no BIOS listed: %+v, %v", r, err)
	}
	if _, err := (Computer{Maker: Dell}).HP(strings.NewReader(hpReferenceXML)); !errors.Is(err, ErrComputer) {
		t.Errorf("not an HP: %v", err)
	}
	for name, bad := range map[string]string{
		"broken": hpReferenceXML[:900], "another root": "<Other />",
		"another code": strings.Replace(hpReferenceXML, `encoding="UTF-8"`, `encoding="UTF-16"`, 1),
	} {
		if _, err := (Computer{Maker: HP}).HP(strings.NewReader(bad)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// Lenovo's list and descriptors as Lenovo writes them (their elements' form and rules, as gluj44us's; the values
// made up): the computer's BIOS packages, for a Japanese Windows and for the others.
const lenovoList = `<?xml version="1.0" encoding="utf-8"?><packages count="5">
  <package><location>https://download.lenovo.com/pccbbs/mobiles/n1ccd22w_2_.xml</location><category>Camera and Card Reader</category><checksum type="sha256">%CAMERA%</checksum></package>
  <package><location>https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml</location><category>BIOS UEFI</category><oslangs></oslangs><checksum type="sha256">%US%</checksum></package>
  <package><location>https://download.lenovo.com/pccbbs/mobiles/gluj44jp_2_.xml</location><category>BIOS UEFI</category><checksum type="sha256">%JP%</checksum></package>
  <package><location>https://evil.example/pccbbs/mobiles/gluj99us_2_.xml</location><category>BIOS UEFI</category><checksum type="sha256">%US%</checksum></package>
  <package><location>https://download.lenovo.com/pccbbs/mobiles/gluj98us_2_.xml</location><category>BIOS UEFI</category><checksum type="md5">%US%</checksum></package>
</packages>`

const lenovoDescriptor = `<?xml version="1.0" encoding="utf-8"?>
<?pcdDescriptor version="0230"?>
<Package name="BIOS_GLUJ_%LANG%" id="gluj44%lang%" version="2.56" hide="False">
  <Title default="EN"><Desc id="EN">ThinkPad BIOS Update %LANG% - 10 [64]</Desc></Title>
  <Severity type="2" />
  <PackageType type="3" />
  <ExtractCommand>gluj44%lang%.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"</ExtractCommand>
  <ReleaseDate>2021-11-01</ReleaseDate>
  <Reboot type="1" />
  <Install rc="0,1" type="cmd" default="EN"><Cmdline id="EN">%PACKAGEPATH%\winuptp.exe –r</Cmdline></Install>
  <DetectInstall>
    <And>
      <_Bios><Level>GLETA2*</Level></_Bios>
      <_EmbeddedControllerVersion><Version>1.13^</Version></_EmbeddedControllerVersion>
    </And>
  </DetectInstall>
  <Dependencies>
    <And>
      %LANGRULE%
      <Or>
        <And>
          <_OS><OS>WIN10</OS><OS>WIN10.*</OS><OS>WIN10-ENT</OS><OS>WIN10-PRO</OS><OS>WIN8.*</OS></_OS>
          <_CPUAddressWidth><AddressWidth>64</AddressWidth></_CPUAddressWidth>
        </And>
        <And>
          <_OS><OS>WIN7-PRO.*</OS></_OS>
          <_RegistryKeyValue type="REG_SZ"><Key>HKEY_LOCAL_MACHINE\SOFTWARE\x</Key><KeyName>InstallName</KeyName></_RegistryKeyValue>
        </And>
      </Or>
      <_Bios><Level>GLET9*</Level><Level>GLETA0*</Level><Level>GLETA1*</Level></_Bios>
    </And>
  </Dependencies>
  <Files>
    <Installer><File><Name>gluj44%lang%.exe</Name><CRC>675D6565878D7FCF25BBC4A39492B89922F21D7B3F957DE8403D7E460533D7B9</CRC><Size>6649392</Size></File></Installer>
    <Readme default="EN"><File id="EN"><Name>gluj44%lang%.txt</Name><CRC>A9EF1BF5CAD7EF355650D2569FE8F9A7ED4C84D49062833C7C09DEFB7697DF06</CRC><Size>36192</Size></File></Readme>
  </Files>
</Package>
`

func descriptorOf(lang string) string {
	rule := `<Not><_OSLang><Lang>JP</Lang></_OSLang></Not>`
	if lang == "jp" {
		rule = `<_OSLang><Lang>JP</Lang></_OSLang>`
	}
	return strings.NewReplacer("%lang%", lang, "%LANG%", strings.ToUpper(lang), "%LANGRULE%", rule).Replace(lenovoDescriptor)
}

// lenovoSite is the list and its descriptors by their address, each descriptor's SHA-256 in the list.
func lenovoSite(descriptors map[string]string) (string, func(string) ([]byte, error), *[]string) {
	sums := map[string]string{"%CAMERA%": sha256Hex("camera")}
	site := map[string]string{"https://download.lenovo.com/pccbbs/mobiles/n1ccd22w_2_.xml": "camera"}
	for lang, d := range descriptors {
		sums["%"+strings.ToUpper(lang)+"%"] = sha256Hex(d)
		site["https://download.lenovo.com/pccbbs/mobiles/gluj44"+lang+"_2_.xml"] = d
	}
	list := lenovoList
	for k, v := range sums {
		list = strings.ReplaceAll(list, k, v)
	}
	var asked []string
	return list, func(url string) ([]byte, error) {
		asked = append(asked, url)
		d, ok := site[url]
		if !ok {
			return nil, errors.New("404")
		}
		return []byte(d), nil
	}, &asked
}

func TestLenovo(t *testing.T) {
	list, get, asked := lenovoSite(map[string]string{"us": descriptorOf("us"), "jp": descriptorOf("jp")})
	t440p := Computer{Maker: Lenovo, Model: "20AN00C1MS", BIOS: "GLET99WW (2.53 )", EC: "1.13",
		Windows: Windows{Major: 10, Edition: "Professional", Version: "22H2", Lang: "pl", Bits: 64}}
	want := Update{
		Name: "ThinkPad BIOS Update US - 10 [64]", Version: "2.56", Released: "2021-11-01", Importance: Recommended,
		URL: "https://download.lenovo.com/pccbbs/mobiles/gluj44us.exe", Size: 6649392,
		SHA256:  "675d6565878d7fcf25bbc4a39492b89922f21d7b3f957de8403d7e460533d7b9",
		Extract: `gluj44us.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"`, Install: `%PACKAGEPATH%\winuptp.exe –r`,
	}
	r, err := t440p.Lenovo(strings.NewReader(list), get)
	if err != nil || r.Latest == nil || *r.Latest != want || !r.Newer {
		t.Fatalf("Lenovo = %+v, %v, newer %v; want %+v, newer", r.Latest, err, r.Newer, want)
	}
	// only the BIOS packages' descriptors on Lenovo's host with a SHA-256 are read
	if len(*asked) != 2 || (*asked)[0] != "https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml" {
		t.Errorf("asked for %v", *asked)
	}
	for name, tc := range map[string]struct {
		c       Computer
		version string // "": none applies
		newer   bool
	}{
		"installed":              {with(t440p, func(c *Computer) { c.BIOS = "GLETA2WW (2.56 )" }), "2.56", false},
		"installed, an older EC": {with(t440p, func(c *Computer) { c.BIOS, c.EC = "GLETA2WW (2.56 )", "1.12" }), "", false},
		"Japanese":               {with(t440p, func(c *Computer) { c.Lang = "ja" }), "2.56", true},
		"Windows 11":             {with(t440p, func(c *Computer) { c.Major = 11 }), "", false},
		"Enterprise":             {with(t440p, func(c *Computer) { c.Edition = "Enterprise" }), "2.56", true},
		"another BIOS":           {with(t440p, func(c *Computer) { c.BIOS = "N1EET99W (1.10 )" }), "", false},
		"32 bits":                {with(t440p, func(c *Computer) { c.Bits = 32 }), "", false},
		"language unknown":       {with(t440p, func(c *Computer) { c.Lang = "" }), "", false},
		"bits unknown":           {with(t440p, func(c *Computer) { c.Bits = 0 }), "", false},
		"EC unknown":             {with(t440p, func(c *Computer) { c.BIOS, c.EC = "GLETA2WW (2.56 )", "" }), "", false}, // installed? can't tell
		"EC unknown, older BIOS": {with(t440p, func(c *Computer) { c.EC = "" }), "2.56", true},                          // its level isn't the update's
	} {
		r, err := tc.c.Lenovo(strings.NewReader(list), get)
		got := ""
		if r.Latest != nil {
			got = r.Latest.Version
		}
		if err != nil || got != tc.version || r.Newer != tc.newer {
			t.Errorf("%s: Lenovo = %+v, %v, newer %v; want %q, newer %v", name, r.Latest, err, r.Newer, tc.version, tc.newer)
		}
		if name == "Japanese" && r.Latest != nil && !strings.HasSuffix(r.Latest.URL, "/gluj44jp.exe") {
			t.Errorf("Japanese: %s", r.Latest.URL)
		}
	}
	// the newest of two that apply, the first listed
	anyLang := strings.Replace(descriptorOf("jp"), `<_OSLang><Lang>JP</Lang></_OSLang>`, ``, 1)
	l2, g2, _ := lenovoSite(map[string]string{"us": strings.Replace(descriptorOf("us"), `version="2.56"`, `version="2.60"`, 1), "jp": anyLang})
	if r, err := t440p.Lenovo(strings.NewReader(l2), g2); err != nil || r.Latest == nil || r.Latest.Version != "2.60" || !r.Newer {
		t.Errorf("the newest of two: %+v, %v", r.Latest, err)
	}
	// of one version, the one that applies before one only installed
	both := strings.Replace(anyLang, `<Level>GLETA1*</Level></_Bios>`, `<Level>GLETA1*</Level><Level>GLETA2*</Level></_Bios>`, 1)
	l3, g3, _ := lenovoSite(map[string]string{"us": descriptorOf("us"), "jp": both})
	if r, err := with(t440p, func(c *Computer) { c.BIOS = "GLETA2WW (2.56 )" }).Lenovo(strings.NewReader(l3), g3); err != nil || r.Latest == nil ||
		!strings.HasSuffix(r.Latest.URL, "/gluj44jp.exe") || r.Newer {
		t.Errorf("one version, applying: %+v, %v", r.Latest, err)
	}
	usBoth := strings.Replace(descriptorOf("us"), `<Level>GLETA1*</Level></_Bios>`, `<Level>GLETA1*</Level><Level>GLETA2*</Level></_Bios>`, 1)
	l5, g5, _ := lenovoSite(map[string]string{"us": usBoth, "jp": anyLang})
	if r, err := with(t440p, func(c *Computer) { c.BIOS = "GLETA2WW (2.56 )" }).Lenovo(strings.NewReader(l5), g5); err != nil || r.Latest == nil ||
		!strings.HasSuffix(r.Latest.URL, "/gluj44us.exe") || r.Newer {
		t.Errorf("one version, applying first: %+v, %v", r.Latest, err)
	}
	// never an older BIOS, whatever its rules say
	l4, g4, _ := lenovoSite(map[string]string{"us": strings.Replace(descriptorOf("us"), `version="2.56"`, `version="2.50"`, 1)})
	if r, err := t440p.Lenovo(strings.NewReader(l4), g4); err != nil || r.Latest == nil || r.Latest.Version != "2.50" || r.Newer {
		t.Errorf("an older one: %+v, %v", r, err)
	}
	// a list of more BIOS packages than a model has: refused, not cut
	more := `<package><location>https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml</location><category>BIOS UEFI</category>` +
		`<checksum type="sha256">` + sha256Hex(descriptorOf("us")) + `</checksum></package>`
	many := strings.Replace(list, "</packages>", strings.Repeat(more, 7)+"</packages>", 1)
	if _, err := t440p.Lenovo(strings.NewReader(many), get); err == nil || !strings.Contains(err.Error(), "more than 8") {
		t.Errorf("many: %v", err)
	}
	if _, err := (Computer{Maker: Dell}).Lenovo(strings.NewReader(list), get); !errors.Is(err, ErrComputer) {
		t.Errorf("not a Lenovo: %v", err)
	}
	// a descriptor that isn't the list's, can't be got, or is too large: no answer at all
	for name, d := range map[string]func() (string, func(string) ([]byte, error)){
		"another descriptor": func() (string, func(string) ([]byte, error)) {
			l, g, _ := lenovoSite(map[string]string{"us": descriptorOf("us"), "jp": descriptorOf("jp")})
			return l, func(url string) ([]byte, error) { b, err := g(url); return append(b, ' '), err }
		},
		"not got": func() (string, func(string) ([]byte, error)) {
			l, _, _ := lenovoSite(map[string]string{"us": descriptorOf("us"), "jp": descriptorOf("jp")})
			return l, func(string) ([]byte, error) { return nil, errors.New("404") }
		},
		"too large": func() (string, func(string) ([]byte, error)) {
			l, g, _ := lenovoSite(map[string]string{"us": descriptorOf("us") + strings.Repeat(" ", MaxDescriptor)})
			return l, g
		},
	} {
		l, g := d()
		if _, err := t440p.Lenovo(strings.NewReader(l), g); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// one that isn't a BIOS package's, or names no file of its own beside it: left out
	for name, d := range map[string]string{
		"a file elsewhere": strings.Replace(descriptorOf("us"), "<Name>gluj44us.exe", "<Name>../gluj44us.exe", 1),
		"a name of dots":   strings.Replace(descriptorOf("us"), "<Name>gluj44us.exe", "<Name>.", 1),
		"no file's hash":   strings.Replace(descriptorOf("us"), "<CRC>675D", "<CRC>", 1),
		"broken":           descriptorOf("us")[:600],
		"another kind":     strings.Replace(descriptorOf("us"), `<PackageType type="3" />`, `<PackageType type="1" />`, 1),
	} {
		l, g, _ := lenovoSite(map[string]string{"us": d, "jp": descriptorOf("jp")})
		if r, err := t440p.Lenovo(strings.NewReader(l), g); err != nil || r.Latest != nil {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
	}
	if _, err := t440p.Lenovo(strings.NewReader("<other/>"), get); err == nil {
		t.Error("another list: no error")
	}
}

func with(c Computer, change func(*Computer)) Computer {
	change(&c)
	return c
}

func TestRules(t *testing.T) {
	c := Computer{BIOS: "GLET99WW (2.53 )", EC: "1.13", Windows: Windows{Major: 11, Edition: "Core", Lang: "en", Bits: 64}}
	edu := with(c, func(c *Computer) { c.Edition = "Education" })
	noWindows := with(c, func(c *Computer) { c.Major = 0 })
	yesRule := rule{XMLName: xmlName("_CPUAddressWidth"), Rules: []rule{{XMLName: xmlName("AddressWidth"), Text: "64"}}}
	noRule := rule{XMLName: xmlName("_CPUAddressWidth"), Rules: []rule{{XMLName: xmlName("AddressWidth"), Text: "32"}}}
	unknownRule := rule{XMLName: xmlName("_PnPID")}
	for name, tc := range map[string]struct {
		r    rule
		want tri
	}{
		"yes": {yesRule, yes}, "no": {noRule, no}, "unknown": {unknownRule, unknown},
		"Not yes":               {rule{XMLName: xmlName("Not"), Rules: []rule{yesRule}}, no},
		"Not unknown":           {rule{XMLName: xmlName("Not"), Rules: []rule{unknownRule}}, unknown},
		"And unknown no":        {rule{XMLName: xmlName("And"), Rules: []rule{unknownRule, noRule}}, no},
		"And unknown yes":       {rule{XMLName: xmlName("And"), Rules: []rule{unknownRule, yesRule}}, unknown},
		"Or unknown yes":        {rule{XMLName: xmlName("Or"), Rules: []rule{unknownRule, yesRule}}, yes},
		"Or unknown no":         {rule{XMLName: xmlName("Or"), Rules: []rule{noRule, unknownRule}}, unknown},
		"Or none":               {rule{XMLName: xmlName("Or")}, no},
		"a test without values": {rule{XMLName: xmlName("_Bios")}, unknown},
		"a test's other form":   {rule{XMLName: xmlName("_Bios"), Rules: []rule{{XMLName: xmlName("Version"), Text: "1"}}}, unknown},
		"Windows 11 Home":       {rule{XMLName: xmlName("_OS"), Rules: []rule{{XMLName: xmlName("OS"), Text: "WIN11-HOME"}}}, yes},
		"Windows 11 any":        {rule{XMLName: xmlName("_OS"), Rules: []rule{{XMLName: xmlName("OS"), Text: "win11.*"}}}, yes},
		"Windows 10":            {rule{XMLName: xmlName("_OS"), Rules: []rule{{XMLName: xmlName("OS"), Text: "WIN10.*"}}}, no},
		"English":               {rule{XMLName: xmlName("_OSLang"), Rules: []rule{{XMLName: xmlName("Lang"), Text: "EN"}}}, yes},
		"Not of two":            {rule{XMLName: xmlName("Not"), Rules: []rule{noRule, noRule}}, unknown},
		"a level, whole":        {rule{XMLName: xmlName("_Bios"), Rules: []rule{{XMLName: xmlName("Level"), Text: "GLET99WW"}}}, yes},
		"a level, ?":            {rule{XMLName: xmlName("_Bios"), Rules: []rule{{XMLName: xmlName("Level"), Text: "GLET9?WW*"}}}, yes},
		"a level, another":      {rule{XMLName: xmlName("_Bios"), Rules: []rule{{XMLName: xmlName("Level"), Text: "GLETA*"}}}, no},
	} {
		if got := (rules{c: c}).eval(tc.r); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
	if got := (rules{c: edu}).eval(rule{XMLName: xmlName("_OS"), Rules: []rule{{XMLName: xmlName("OS"), Text: "WIN11-EDU"}}}); got != yes {
		t.Errorf("Education: %d", got)
	}
	if got := (rules{c: noWindows}).eval(rule{XMLName: xmlName("_OS"), Rules: []rule{{XMLName: xmlName("OS"), Text: "WIN11"}}}); got != unknown {
		t.Errorf("no Windows known: %d", got)
	}
	if got := (rules{c: c, anyLevel: true}).eval(rule{XMLName: xmlName("_Bios"), Rules: []rule{{XMLName: xmlName("Level"), Text: "X*"}}}); got != yes {
		t.Errorf("any level: %d", got)
	}
	for _, tc := range []struct {
		spec, v string
		want    bool
	}{
		{"1.13^", "1.13", true}, {"1.13^", "1.20", true}, {"1.13^", "1.12", false}, {"^1.13", "1.12", true},
		{"^1.13", "1.14", false}, {"1.10^1.20", "1.15", true}, {"1.10^1.20", "1.21", false}, {"1.13", "1.13", true},
		{"1.13", "1.14", false},
	} {
		if got, err := versionIn(tc.spec, tc.v); err != nil || got != tc.want {
			t.Errorf("versionIn(%q, %q) = %v, %v", tc.spec, tc.v, got, err)
		}
	}
	for _, spec := range []string{"^", "1.13^"} {
		if _, err := versionIn(spec, map[string]string{"^": "1.13", "1.13^": ""}[spec]); err == nil {
			t.Errorf("versionIn(%q): no error", spec)
		}
	}
	for _, tc := range []struct {
		p, s   string
		prefix bool
		want   bool
	}{
		{"GLET9*", "GLET99WW (2.53 )", true, true}, {"glet9*", "GLET99WW", true, true}, {"GLETA*", "GLET99WW", true, false},
		{"GLET99WW", "GLET99WW (2.53 )", true, true}, {"G.ET*", "GLET99WW", true, false}, {"GLET9?WW", "GLET99WW", true, true},
		{"WIN10.*", "WIN10-PRO", false, true}, {"WIN11", "WIN11-PRO", false, false}, {"WIN11", "WIN11", false, true},
	} {
		if got, err := globMatch(tc.p, tc.s, tc.prefix); err != nil || got != tc.want {
			t.Errorf("globMatch(%q, %q, %v) = %v, %v", tc.p, tc.s, tc.prefix, got, err)
		}
	}
}

// TestRealCatalogs reads the makers' real catalogs, downloaded into the directory WMANAGER_TEST_CATALOGS names
// (unpacked: CatalogPC.xml as Dell's cabinet holds it, 8549_64_11.0.24H2.xml as HP's, 20AN_Win10.xml, 21ML_Win11.xml
// and 21KC_Win11.xml with their BIOS descriptors beside them: trial 43's Latitude 5490, EliteBook 840 G6 and ThinkPad
// T440p, and a ThinkPad T14 Gen 5 and X1 Carbon Gen 12), so a change of their forms is seen: run by hand, as
// `WMANAGER_TEST_CATALOGS=dir go test -run TestRealCatalogs ./agent/internal/firmware`.
func TestRealCatalogs(t *testing.T) {
	dir := os.Getenv("WMANAGER_TEST_CATALOGS")
	if dir == "" {
		t.Skip("WMANAGER_TEST_CATALOGS not set")
	}
	open := func(name string) *os.File {
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	check := func(maker string, r Result, err error) {
		t.Helper()
		if err != nil || r.Latest == nil || !r.Newer || r.Latest.Version == "" || r.Latest.URL == "" || r.Latest.Name == "" ||
			r.Latest.SHA256 == "" && r.Latest.MD5 == "" {
			t.Fatalf("%s: %+v, %v", maker, r.Latest, err)
		}
		t.Logf("%s: %+v", maker, *r.Latest)
	}
	upToDate := func(maker string, r Result, err error) {
		t.Helper()
		if err != nil || r.Latest == nil || r.Newer {
			t.Fatalf("%s up to date: %+v, %v", maker, r, err)
		}
	}
	r, err := (Computer{Maker: Dell, SKU: "0816", BIOS: "1.0.0"}).Dell(open("CatalogPC.xml"))
	check("Dell", r, err)
	latest := r.Latest.Version
	r, err = (Computer{Maker: Dell, SKU: "0816", BIOS: latest}).Dell(open("CatalogPC.xml"))
	upToDate("Dell", r, err)
	r, err = (Computer{Maker: HP, Board: "8549", BIOS: "R70 Ver. 01.00.00"}).HP(open("8549_64_11.0.24H2.xml"))
	check("HP", r, err)
	r, err = (Computer{Maker: HP, Board: "8549", BIOS: "R70 Ver. " + r.Latest.Version}).HP(open("8549_64_11.0.24H2.xml"))
	upToDate("HP", r, err)
	descriptor := func(url string) ([]byte, error) {
		return os.ReadFile(filepath.Join(dir, url[strings.LastIndex(url, "/")+1:]))
	}
	win10 := Windows{Major: 10, Edition: "Professional", Lang: "en", Bits: 64}
	r, err = (Computer{Maker: Lenovo, Model: "20AN00C1MS", BIOS: "GLET90WW (2.44 )", EC: "1.13", Windows: win10}).
		Lenovo(open("20AN_Win10.xml"), descriptor)
	check("Lenovo T440p", r, err)
	r, err = (Computer{Maker: Lenovo, Model: "20AN00C1MS", BIOS: "GLETA2WW (2.56 )", EC: "1.13", Windows: win10}).
		Lenovo(open("20AN_Win10.xml"), descriptor)
	upToDate("Lenovo T440p", r, err)
	win11 := Windows{Major: 11, Edition: "Professional", Lang: "pl", Bits: 64}
	for model, bios := range map[string]string{"21ML": "N47ET16W (1.06 )", "21KC": "N3YET60W (1.25 )"} {
		r, err = (Computer{Maker: Lenovo, Model: model + "000AUS", BIOS: bios, Windows: win11}).Lenovo(open(model+"_Win11.xml"), descriptor)
		check("Lenovo "+model, r, err)
	}
}
