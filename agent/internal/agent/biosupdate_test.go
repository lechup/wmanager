package agent

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/firmware"
	"github.com/lechup/wmanager/internal/agentproto"
)

// biosUpdateAgent is firmwareAgent with Windows' signature check (a file "unsigned" refused) and the makers' unpacking
// (the folder unpacked made with HP's and Lenovo's install programs in it, an HP's SoftPaq ending with 1168 as HP's do)
// stood in for, saying what they were asked.
func biosUpdateAgent(t *testing.T, m *makers, c *firmware.Computer) (a *Agent, signed, unpacked *[]string) {
	a, _ = firmwareAgent(t, m, c)
	signed, unpacked = &[]string{}, &[]string{}
	a.CheckSigned = func(_ context.Context, file string, signers []string) error {
		*signed = append(*signed, filepath.Base(file)+":"+strings.Join(signers, ","))
		if b, err := os.ReadFile(file); err != nil || string(b) == "unsigned" {
			return errors.New("the file's signature: NotSigned")
		}
		return nil
	}
	a.RunUnpack = func(_ context.Context, dir, file, args string) (int, error) {
		*unpacked = append(*unpacked, filepath.Base(file)+" "+args)
		if filepath.Dir(file) != dir {
			return -1, errors.New("not run in its folder")
		}
		into := filepath.Join(dir, "unpacked")
		if err := os.MkdirAll(into, 0o700); err != nil {
			return -1, err
		}
		for _, f := range []string{"HpFirmwareUpdRec.exe", "winuptp.exe"} {
			if err := os.WriteFile(filepath.Join(into, f), []byte("x"), 0o600); err != nil {
				return -1, err
			}
		}
		if strings.HasPrefix(filepath.Base(file), "sp") {
			return 1168, nil
		}
		return 0, nil
	}
	return a, signed, unpacked
}

// dellCatalog is a Dell catalog listing one BIOS for the Latitude 5490, its file body's.
func dellCatalog(path, body string, size int) string {
	sum := md5.Sum([]byte(body))
	return `<?xml version="1.0" encoding="utf-8"?><Manifest>
  <SoftwareComponent path="` + path + `" vendorVersion="1.41.0" releaseDate="June 12, 2025"
      hashMD5="` + hex.EncodeToString(sum[:]) + `" size="` + strconv.Itoa(size) + `">
    <Name><Display lang="en"><![CDATA[Dell Latitude 5490 System BIOS]]></Display></Name>
    <ComponentType value="BIOS" /><Criticality value="2" />
    <SupportedSystems><Brand><Model systemID="0816" /></Brand></SupportedSystems>
  </SoftwareComponent></Manifest>`
}

func TestBIOSUpdateDell(t *testing.T) {
	m := newMakers(t)
	const cat = "https://downloads.dell.com/catalog/CatalogPC.cab"
	const file = "https://downloads.dell.com/FOLDER4/1/Latitude_5X90_1.41.0.exe"
	body := "a Dell BIOS"
	m.set(cat, dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.exe", body, len(body)))
	m.set(file, body)
	c := firmware.Computer{Maker: firmware.Dell, SKU: "0816", BIOS: "1.38.0"}
	a, signed, unpacked := biosUpdateAgent(t, m, &c)
	dir := filepath.Join(a.Dir, BIOSUpdateDir)

	u, err := a.FetchBIOSUpdate(t.Context())
	want := BIOSUpdate{Maker: "dell", Current: "1.38.0", Newer: true, Name: "Dell Latitude 5490 System BIOS",
		Version: "1.41.0", Released: "2025-06-12", Importance: firmware.Critical,
		File: filepath.Join(dir, "Latitude_5X90_1.41.0.exe"), Dir: dir, Program: filepath.Join(dir, "Latitude_5X90_1.41.0.exe"), Arguments: "/s /l=" + dir + `\dup.log`}
	if err != nil || u != want {
		t.Fatalf("fetched: %+v, %v", u, err)
	}
	if b, err := os.ReadFile(u.File); err != nil || string(b) != body {
		t.Errorf("the file: %q, %v", b, err)
	}
	if got := m.take(); !slices.Equal(got, []string{"downloads.dell.com/catalog/CatalogPC.cab",
		"downloads.dell.com/FOLDER4/1/Latitude_5X90_1.41.0.exe"}) {
		t.Errorf("asked %q", got)
	}
	if !slices.Equal(*signed, []string{"Latitude_5X90_1.41.0.exe:Dell Technologies Inc.,Dell Inc."}) || len(*unpacked) != 0 {
		t.Errorf("signed %q, unpacked %q", *signed, *unpacked)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 { // the catalog not kept
		t.Errorf("the folder holds %v", entries)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the folder: %v, %v", fi, err)
	}

	// Again: the folder made anew, nothing of before in it
	os.WriteFile(filepath.Join(dir, "left.exe"), []byte("x"), 0o600)
	if u, err := a.FetchBIOSUpdate(t.Context()); err != nil || !u.Newer {
		t.Fatalf("again: %+v, %v", u, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "left.exe")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file of before kept: %v", err)
	}
	// Cleared
	if err := a.ClearBIOSUpdate(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("not cleared: %v", err)
	}
	if err := a.ClearBIOSUpdate(); err != nil {
		t.Errorf("cleared twice: %v", err)
	}

	// Refused, nothing kept: another file than the catalog's (its hash, its size), one not signed by Dell, none there
	gone := func(what string) {
		t.Helper()
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the folder kept: %v", what, err)
		}
	}
	for _, x := range []struct{ name, body, catalog, err string }{
		{"another file", "a Dell BIOT", dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.exe", body, len(body)), "its hash isn't its catalog's"},
		{"a shorter one", "a Dell", dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.exe", body, len(body)), "6 bytes, not its catalog's 11"},
		{"a size not told", "stream:20", dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.exe", body, len(body)), "20 bytes, not its catalog's 11"},
		{"not signed", "unsigned", dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.exe", "unsigned", 8), "NotSigned"},
		{"not there", "status:500", dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.exe", body, len(body)), "500"},
		{"not a program", body, dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.zip", body, len(body)), "isn't a maker's program"},
	} {
		m.set(cat, x.catalog)
		m.set(file, x.body)
		m.set(strings.Replace(file, ".exe", ".zip", 1), x.body)
		if u, err := a.FetchBIOSUpdate(t.Context()); err == nil || !strings.Contains(err.Error(), x.err) {
			t.Errorf("%s: %+v, %v", x.name, u, err)
		}
		gone(x.name)
	}

	// None newer: nothing downloaded, nothing kept
	m.set(cat, dellCatalog("FOLDER4/1/Latitude_5X90_1.41.0.exe", body, len(body)))
	m.set(file, body)
	m.take()
	c.BIOS = "1.41.0"
	if u, err := a.FetchBIOSUpdate(t.Context()); err != nil || u != (BIOSUpdate{Maker: "dell", Current: "1.41.0"}) {
		t.Errorf("up to date: %+v, %v", u, err)
	}
	if got := m.take(); !slices.Equal(got, []string{"downloads.dell.com/catalog/CatalogPC.cab"}) {
		t.Errorf("asked %q", got)
	}
	gone("up to date")
	// A model its catalog doesn't list
	c.BIOS, c.SKU = "1.38.0", "0999"
	if u, err := a.FetchBIOSUpdate(t.Context()); err != nil || u.Newer {
		t.Errorf("not listed: %+v, %v", u, err)
	}
	// Another maker: nothing asked
	c = firmware.Computer{BIOS: "1.0"}
	m.take()
	if u, err := a.FetchBIOSUpdate(t.Context()); err != nil || u != (BIOSUpdate{Current: "1.0"}) || len(m.take()) != 0 {
		t.Errorf("another maker: %+v, %v", u, err)
	}
	gone("another maker")
	// The computer not read; no signature checked on this system
	c.Maker = "fail"
	if _, err := a.FetchBIOSUpdate(t.Context()); err == nil || !strings.Contains(err.Error(), "WMI") {
		t.Errorf("not read: %v", err)
	}
	a.CheckSigned = nil
	if _, err := a.FetchBIOSUpdate(t.Context()); err == nil {
		t.Error("fetched with no signature checked")
	}
}

func TestBIOSUpdateHPAndLenovo(t *testing.T) {
	m := newMakers(t)
	body := "an HP SoftPaq"
	sum := sha256.Sum256([]byte(body))
	const hpRef = "https://hpia.hpcloud.hp.com/ref/8549/8549_64_11.0.24h2.cab"
	hpFile := strings.NewReplacer("5B6D0DF5CBC163DC384BEBB172FE34C56D6E3B11AA25CB4A494171E21C1E6E76", hex.EncodeToString(sum[:]),
		"<Size>21768288</Size>", "<Size>"+strconv.Itoa(len(body))+"</Size>").Replace(testHPReference)
	m.set(hpRef, strings.Replace(hpFile, "<Url>", `<SilentInstall>"HpFirmwareUpdRec.exe" -r -b -s</SilentInstall><Url>`, 1))
	m.set("https://ftp.hp.com/pub/softpaq/sp175501-176000/sp175875.exe", body)
	hp := firmware.Computer{Maker: firmware.HP, Board: "8549", BIOS: "R70 Ver. 01.30.00",
		Windows: firmware.Windows{Major: 11, Version: "24H2"}}
	a, signed, unpacked := biosUpdateAgent(t, m, &hp)
	dir := filepath.Join(a.Dir, BIOSUpdateDir)
	u, err := a.FetchBIOSUpdate(t.Context())
	if err != nil || !u.Newer || u.Version != "01.37.01" || u.File != filepath.Join(dir, "sp175875.exe") ||
		u.Dir != filepath.Join(dir, "unpacked") || u.Install != `"HpFirmwareUpdRec.exe" -r -b -s` ||
		u.Program != filepath.Join(dir, "unpacked", "HpFirmwareUpdRec.exe") || u.Arguments != "-b -s" { // the maker's own restart left out
		t.Fatalf("HP: %+v, %v", u, err)
	}
	if !slices.Equal(*signed, []string{"sp175875.exe:HP Inc."}) ||
		!slices.Equal(*unpacked, []string{"sp175875.exe /s /e /f " + filepath.Join(dir, "unpacked")}) {
		t.Errorf("signed %q, unpacked %q", *signed, *unpacked)
	}
	// Its install's program not unpacked, another exit code, not run: nothing kept
	for _, x := range []struct {
		code int
		err  error
		want string
	}{
		{0, nil, "sp175875.exe: its install's program HpFirmwareUpdRec.exe isn't in its package"},
		{87, nil, "sp175875.exe not unpacked: exit code 87"},
		{-1, errors.New("context deadline exceeded"), "sp175875.exe not unpacked: context deadline exceeded"},
	} {
		a.RunUnpack = func(context.Context, string, string, string) (int, error) { return x.code, x.err }
		if _, err := a.FetchBIOSUpdate(t.Context()); err == nil || err.Error() != x.want {
			t.Errorf("%d: %v", x.code, err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%d: the folder kept: %v", x.code, err)
		}
	}
	a.RunUnpack = nil
	if _, err := a.FetchBIOSUpdate(t.Context()); err == nil {
		t.Error("an HP's fetched without its unpacking")
	}
	// An HP's without its install in its catalog: nothing to run it by
	m.set(hpRef, hpFile)
	if _, err := a.FetchBIOSUpdate(t.Context()); err == nil || err.Error() != "sp175875.exe: no install in its catalog" {
		t.Errorf("no install: %v", err)
	}

	// Lenovo: its package, unpacked by its extract command
	body = "a Lenovo package"
	sum = sha256.Sum256([]byte(body))
	desc := strings.NewReplacer(
		"675D6565878D7FCF25BBC4A39492B89922F21D7B3F957DE8403D7E460533D7B9", hex.EncodeToString(sum[:]),
		"<Size>6649392</Size>", "<Size>"+strconv.Itoa(len(body))+"</Size>",
		"<Files>", `<ExtractCommand>gluj44us.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"</ExtractCommand>`+
			`<Install rc="0" type="cmd" default="EN"><Cmdline>%PACKAGEPATH%\winuptp.exe -s</Cmdline></Install><Files>`).Replace(testLenovoDescriptor)
	dsum := sha256.Sum256([]byte(desc))
	m.set("https://download.lenovo.com/catalog/20AN_Win10.xml", `<packages><package>`+
		`<location>https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml</location><category>BIOS UEFI</category>`+
		`<checksum type="sha256">`+hex.EncodeToString(dsum[:])+`</checksum></package></packages>`)
	m.set("https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml", desc)
	m.set("https://download.lenovo.com/pccbbs/mobiles/gluj44us.exe", body)
	lenovo := firmware.Computer{Maker: firmware.Lenovo, Model: "20AN00C1MS", BIOS: "GLET99WW (2.53 )",
		Windows: firmware.Windows{Major: 10, Lang: "en", Bits: 64}}
	a, signed, unpacked = biosUpdateAgent(t, m, &lenovo)
	dir = filepath.Join(a.Dir, BIOSUpdateDir)
	u, err = a.FetchBIOSUpdate(t.Context())
	if err != nil || !u.Newer || u.Version != "2.56" || u.Dir != filepath.Join(dir, "unpacked") ||
		u.Install != `%PACKAGEPATH%\winuptp.exe -s` || u.Program != filepath.Join(dir, "unpacked", "winuptp.exe") || u.Arguments != "-s" {
		t.Fatalf("Lenovo: %+v, %v", u, err)
	}
	if !slices.Equal(*signed, []string{"gluj44us.exe:Lenovo"}) ||
		!slices.Equal(*unpacked, []string{`gluj44us.exe /VERYSILENT /DIR=` + filepath.Join(dir, "unpacked") + ` /EXTRACT="YES"`}) {
		t.Errorf("signed %q, unpacked %q", *signed, *unpacked)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 { // the file and its folder, the list not kept
		t.Errorf("the folder holds %v", entries)
	}
	// A title of 100 kB (the review of 2026-12-29): clipped as the inventory's, in the record and what is told
	serve := func(desc string) {
		dsum := sha256.Sum256([]byte(desc))
		m.set("https://download.lenovo.com/catalog/20AN_Win10.xml", `<packages><package>`+
			`<location>https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml</location><category>BIOS UEFI</category>`+
			`<checksum type="sha256">`+hex.EncodeToString(dsum[:])+`</checksum></package></packages>`)
		m.set("https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml", desc)
	}
	serve(strings.Replace(desc, "ThinkPad BIOS Update", strings.Repeat("ThinkPad ", 100<<10/9), 1))
	if u, err := a.FetchBIOSUpdate(t.Context()); err != nil || len(u.Name) > agentproto.MaxFirmwareText ||
		!strings.HasPrefix(u.Name, "ThinkPad ThinkPad") {
		t.Errorf("a long title: %d bytes, %v", len(u.Name), err)
	}
	serve(desc)
	// HP's code for "extracted" isn't Lenovo's
	run := a.RunUnpack
	a.RunUnpack = func(ctx context.Context, dir, file, args string) (int, error) {
		run(ctx, dir, file, args)
		return 1168, nil
	}
	if _, err := a.FetchBIOSUpdate(t.Context()); err == nil || !strings.Contains(err.Error(), "exit code 1168") {
		t.Errorf("Lenovo's 1168: %v", err)
	}
	a.RunUnpack = run
	// An extract command running another program: refused before it runs
	desc = strings.Replace(desc, "<ExtractCommand>gluj44us.exe", "<ExtractCommand>calc.exe", 1)
	dsum = sha256.Sum256([]byte(desc))
	m.set("https://download.lenovo.com/catalog/20AN_Win10.xml", `<packages><package>`+
		`<location>https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml</location><category>BIOS UEFI</category>`+
		`<checksum type="sha256">`+hex.EncodeToString(dsum[:])+`</checksum></package></packages>`)
	m.set("https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml", desc)
	*unpacked = nil
	if _, err := a.FetchBIOSUpdate(t.Context()); !errors.Is(err, firmware.ErrUnpack) || len(*unpacked) != 0 {
		t.Errorf("another program: %v, %q", err, *unpacked)
	}
}

// paced answers every request with its body in parts, one each delay (after stop parts, none more), as a slow link
// brings them; a part waits for the request's end too.
type paced struct {
	body  []byte
	parts int
	delay time.Duration
	stop  int // 0: all of them
}

func (p *paced) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(p.body)), Header: http.Header{},
		Body: &pacedBody{p: p, ctx: r.Context(), rest: p.body}, Request: r}, nil
}

type pacedBody struct {
	p    *paced
	ctx  context.Context
	rest []byte
	n    int
}

func (b *pacedBody) Close() error { return nil }

func (b *pacedBody) Read(buf []byte) (int, error) {
	if len(b.rest) == 0 {
		return 0, io.EOF
	}
	wait := b.p.delay
	if b.p.stop > 0 && b.n >= b.p.stop {
		wait = time.Hour
	}
	select {
	case <-time.After(wait):
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	}
	part := min(len(b.rest), max(1, len(b.p.body)/b.p.parts), len(buf))
	copy(buf, b.rest[:part])
	b.rest, b.n = b.rest[part:], b.n+1
	return part, nil
}

// A BIOS file isn't held to the catalogs' time (the review of 2026-12-29: a file of a hundred MB on a slow link): it
// comes as long as it keeps coming, its hash checked, where a catalog at that pace is cut at its time; one that stops
// coming for longer than fileStall, or comes slower than its size allows in all, fails.
func TestFetchFileSlowLink(t *testing.T) {
	defer func(t, s, f time.Duration) { firmwareTimeout, fileStall, fileFirst = t, s, f }(firmwareTimeout, fileStall, fileFirst)
	firmwareTimeout, fileStall = 300*time.Millisecond, 400*time.Millisecond
	ctx := context.Background()
	dir := t.TempDir()
	body := []byte(strings.Repeat("a BIOS file's bytes ", 100))
	sum := sha256.Sum256(body)
	u := firmware.Update{URL: "https://ftp.hp.com/pub/softpaq/sp1/sp1.exe", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))}
	slow := &paced{body: body, parts: 10, delay: 100 * time.Millisecond} // a second in all, a part each 0.1 s
	hc := (&Agent{FirmwareTransport: slow}).firmwareClient()

	if err := (&Agent{}).fetchFile(ctx, hc, u, filepath.Join(dir, "sp1.exe")); err != nil {
		t.Fatalf("a file on a slow link: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "sp1.exe")); err != nil || string(got) != string(body) {
		t.Fatalf("the file: %v", err)
	}
	if _, err := (&Agent{}).download(ctx, hc, u.URL, "", "", filepath.Join(dir, "catalog.cab"), 1<<20); err == nil {
		t.Fatal("a catalog at that pace taken past its time")
	}
	// It stops coming: cut once fileStall is up
	stalled := &paced{body: body, parts: 10, delay: 100 * time.Millisecond, stop: 3}
	start := time.Now()
	err := (&Agent{}).fetchFile(ctx, (&Agent{FirmwareTransport: stalled}).firmwareClient(), u, filepath.Join(dir, "sp2.exe"))
	if !errors.Is(err, errFileStalled) || time.Since(start) > 10*time.Second {
		t.Fatalf("a file that stopped coming: %v after %v", err, time.Since(start))
	}
	// Slower in all than its size allows (fileFirst shortened: a part each 0.1 s, the whole a second)
	fileFirst = 500 * time.Millisecond
	if err := (&Agent{}).fetchFile(ctx, hc, u, filepath.Join(dir, "sp3.exe")); !errors.Is(err, errFileSlow) {
		t.Fatalf("a file too slow in all: %v", err)
	}
}
