package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/firmware"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/servertest"
)

const testDellCatalog = `<?xml version="1.0" encoding="utf-8"?>
<Manifest>
  <SoftwareComponent path="FOLDER1/1/Latitude_5X90_1.41.0.exe" vendorVersion="1.41.0" releaseDate="June 12, 2025"
      hashMD5="03bf03c45a082609402d802b6c32105e" size="13662488">
    <Name><Display lang="en"><![CDATA[Dell Latitude 5490 System BIOS]]></Display></Name>
    <ComponentType value="BIOS" />
    <Criticality value="2" />
    <SupportedSystems><Brand><Model systemID="0816" /></Brand></SupportedSystems>
  </SoftwareComponent>
</Manifest>`

const testHPReference = `<?xml version="1.0" encoding="utf-8"?>
<ImagePal><Solutions>
  <UpdateInfo>
    <Name>HP BIOS and System Firmware (R70)</Name><Category>BIOS - System Firmware</Category><Version>01.37.01</Version>
    <ReleaseType>Recommended</ReleaseType><Url>ftp.hp.com/pub/softpaq/sp175501-176000/sp175875.exe</Url>
    <SHA256>5B6D0DF5CBC163DC384BEBB172FE34C56D6E3B11AA25CB4A494171E21C1E6E76</SHA256><Size>21768288</Size>
    <DateReleased>2026-12-11</DateReleased>
    <DetailFileInformation><BiosDetail><BiosFamily>R70</BiosFamily></BiosDetail></DetailFileInformation>
  </UpdateInfo>
</Solutions></ImagePal>`

const testLenovoDescriptor = `<?xml version="1.0" encoding="utf-8"?>
<Package name="BIOS_GLUJ_US" id="gluj44us" version="2.56">
  <Title default="EN"><Desc id="EN">ThinkPad BIOS Update</Desc></Title>
  <Severity type="2" /><PackageType type="3" /><ReleaseDate>2021-11-01</ReleaseDate>
  <DetectInstall><_Bios><Level>GLETA2*</Level></_Bios></DetectInstall>
  <Dependencies><_Bios><Level>GLET9*</Level></_Bios></Dependencies>
  <Files><Installer><File><Name>gluj44us.exe</Name>
    <CRC>675D6565878D7FCF25BBC4A39492B89922F21D7B3F957DE8403D7E460533D7B9</CRC><Size>6649392</Size></File></Installer></Files>
</Package>`

// makers is the makers' hosts: each address's body, asked with ServeContent (its ETag and time: conditional requests
// answered 304), and what was asked.
type makers struct {
	mu    sync.Mutex
	files map[string]string // host and path: body
	asked []string          // host and path, with " 304" when not modified
	etag  string            // the ETag every answer gives ("": one of its body)
	// changed is when each address's body was set, its Last-Modified: a minute later each time
	changed map[string]time.Time
	at      time.Time
	down    bool // every answer a 500
	srv     *httptest.Server
}

func newMakers(t *testing.T) *makers {
	m := &makers{files: map[string]string{}, changed: map[string]time.Time{}, at: time.Date(2026, 6, 23, 14, 36, 45, 0, time.UTC)}
	m.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		body, ok := m.files[r.Host+r.URL.Path]
		down := m.down
		m.mu.Unlock()
		if body == "status:500" || down {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		if n, ok := strings.CutPrefix(body, "length:"); ok { // a length told, nothing sent
			w.Header().Set("Content-Length", n)
			return
		}
		if n, ok := strings.CutPrefix(body, "stream:"); ok { // n bytes, chunked: no length told
			size, _ := strconv.Atoi(n)
			chunk := bytes.Repeat([]byte(" "), 64<<10)
			for ; size > 0; size -= len(chunk) {
				w.Write(chunk[:min(size, len(chunk))])
				w.(http.Flusher).Flush()
			}
			return
		}
		if strings.HasPrefix(body, "redirect:") {
			http.Redirect(w, r, strings.TrimPrefix(body, "redirect:"), http.StatusFound)
			return
		}
		if !ok {
			m.mu.Lock()
			m.asked = append(m.asked, r.Host+r.URL.Path+" 404")
			m.mu.Unlock()
			http.NotFound(w, r)
			return
		}
		sum := sha256.Sum256([]byte(body))
		w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
		if m.etag != "" {
			w.Header().Set("ETag", m.etag)
		}
		if r.Host == "downloads.dell.com" { // Dell's host answers If-Modified-Since only
			r.Header.Del("If-None-Match")
		}
		rec := &statusOf{ResponseWriter: w}
		m.mu.Lock()
		changed := m.changed[r.Host+r.URL.Path]
		m.mu.Unlock()
		http.ServeContent(rec, r, "", changed, strings.NewReader(body))
		m.mu.Lock()
		if rec.status == http.StatusNotModified {
			m.asked = append(m.asked, r.Host+r.URL.Path+" 304")
		} else {
			m.asked = append(m.asked, r.Host+r.URL.Path)
		}
		m.mu.Unlock()
	}))
	t.Cleanup(m.srv.Close)
	return m
}

type statusOf struct {
	http.ResponseWriter
	status int
}

func (s *statusOf) WriteHeader(code int) { s.status = code; s.ResponseWriter.WriteHeader(code) }

func (m *makers) set(url, body string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[strings.TrimPrefix(url, "https://")] = body
	m.at = m.at.Add(time.Minute)
	m.changed[strings.TrimPrefix(url, "https://")] = m.at
}

func (m *makers) take() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.asked
	m.asked = nil
	return a
}

// RoundTrip sends a request for any host to the makers' server, its Host kept.
func (m *makers) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.URL.Host, r2.Host = strings.TrimPrefix(m.srv.URL, "https://"), r.URL.Host
	return m.srv.Client().Transport.RoundTrip(r2)
}

// firmwareAgent is an agent reading the computer given, its cabinets "unpacked" by copying them as the catalog.
func firmwareAgent(t *testing.T, m *makers, c *firmware.Computer) (*Agent, *[]string) {
	var unpacked []string
	a := &Agent{Dir: t.TempDir(), Log: slog.New(slog.DiscardHandler), FirmwareTransport: m}
	a.ReadComputer = func(context.Context) (firmware.Computer, error) {
		if c.Maker == "fail" {
			return firmware.Computer{}, errors.New("WMI isn't answering")
		}
		return *c, nil
	}
	a.Unpack = func(_ context.Context, cabinet, dir string, signers []string) error {
		unpacked = append(unpacked, strings.Join(signers, ","))
		b, err := os.ReadFile(cabinet)
		if err != nil {
			return err
		}
		if string(b) == "unsigned" {
			return errors.New("the cabinet's signature: NotSigned")
		}
		return os.WriteFile(filepath.Join(dir, filepath.Base(cabinet)), b, 0o600) // as expand.exe names it
	}
	return a, &unpacked
}

func TestFirmwareDell(t *testing.T) {
	m := newMakers(t)
	m.set("https://downloads.dell.com/catalog/CatalogPC.cab", testDellCatalog)
	c := firmware.Computer{Maker: firmware.Dell, SKU: "0816", BIOS: "1.38.0"}
	a, unpacked := firmwareAgent(t, m, &c)
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	a.Clock = func() time.Time { return t0 }

	s := a.readFirmware(t.Context(), firmwareState{})
	want := &agentproto.Firmware{Checked: "2026-12-19T10:00:00Z", Maker: "dell", BIOS: "1.38.0", Newer: true,
		Latest: &agentproto.FirmwareUpdate{Name: "Dell Latitude 5490 System BIOS", Version: "1.41.0",
			Released: "2025-06-12", Importance: firmware.Critical, Size: 13662488}}
	if s.Failed != "" || !sameJSON(s.Found, want) || !want.Valid() {
		t.Fatalf("read: %+v, %s", s.Found, s.Failed)
	}
	if got := m.take(); !slices.Equal(got, []string{"downloads.dell.com/catalog/CatalogPC.cab"}) {
		t.Errorf("asked %q", got)
	}
	if !slices.Equal(*unpacked, []string{"Dell Technologies Inc.,Dell Inc."}) {
		t.Errorf("unpacked %q", *unpacked)
	}
	if st := a.firmwareNow(); st == nil || !sameJSON(st.Found, want) {
		t.Error("not for the inventory")
	}
	var kept firmwareState
	if err := read(a.Dir, FirmwareFile, &kept); err != nil || !sameJSON(kept, s) || kept.Computer != c {
		t.Errorf("kept: %+v, %v", kept, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(a.Dir, firmwareDir)); len(entries) != 1 || entries[0].Name() != "catalog.cab" {
		t.Errorf("the folder holds %v", entries)
	}

	// A day later: not changed, nor the computer; asked if it changed only, nothing unpacked
	t1 := t0.Add(FirmwareEvery)
	a.Clock = func() time.Time { return t1 }
	s = a.readFirmware(t.Context(), kept)
	if s.Failed != "" || s.Found.Checked != "2026-12-20T10:00:00Z" || !s.Found.Newer || len(*unpacked) != 1 {
		t.Errorf("not changed: %+v, %s, %d", s.Found, s.Failed, len(*unpacked))
	}
	if got := m.take(); !slices.Equal(got, []string{"downloads.dell.com/catalog/CatalogPC.cab 304"}) {
		t.Errorf("asked %q", got)
	}

	// The BIOS updated, and the reading fails: the finding before kept, with the computer it was matched with
	c.BIOS = "1.41.0"
	m.mu.Lock()
	m.down = true
	m.mu.Unlock()
	s = a.readFirmware(t.Context(), s)
	if !strings.Contains(s.Failed, "500") || s.Found.BIOS != "1.38.0" || s.Computer.BIOS != "1.38.0" {
		t.Errorf("failed: %+v, %+v", s.Found, s)
	}
	// Then not changed: read again from the copy kept, for the BIOS updated
	m.mu.Lock()
	m.down = false
	m.mu.Unlock()
	s = a.readFirmware(t.Context(), s)
	if s.Failed != "" || s.Found.Newer || s.Found.BIOS != "1.41.0" || len(*unpacked) != 2 {
		t.Errorf("updated: %+v, %s", s.Found, s.Failed)
	}
	if got := m.take(); !slices.Equal(got[len(got)-1:], []string{"downloads.dell.com/catalog/CatalogPC.cab 304"}) {
		t.Errorf("asked %q", got)
	}

	// A cabinet not signed by Dell: the finding before kept, the error shown, read whole next time
	m.set("https://downloads.dell.com/catalog/CatalogPC.cab", "unsigned")
	before := s
	s = a.readFirmware(t.Context(), s)
	if s.Failed != "the cabinet's signature: NotSigned" || s.Fails != 1 || !sameJSON(s.Found, before.Found) || s.ETag != "" {
		t.Errorf("unsigned: %+v", s)
	}
	if due := s.due(); !due.Equal(t1.Add(firmwareRetry)) {
		t.Errorf("due %v", due)
	}
	s.Fails = 20
	if due := s.due(); !due.Equal(t1.Add(firmwareRetryMost)) {
		t.Errorf("due %v", due)
	}
}

func TestFirmwareHPAndLenovo(t *testing.T) {
	m := newMakers(t)
	ref := "https://hpia.hpcloud.hp.com/ref/8549/8549_64_11.0."
	m.set(ref+"24h2.cab", testHPReference)
	hp := firmware.Computer{Maker: firmware.HP, Board: "8549", BIOS: "R70 Ver. 01.37.01",
		Windows: firmware.Windows{Major: 11, Version: "25H2"}}
	a, unpacked := firmwareAgent(t, m, &hp)
	s := a.readFirmware(t.Context(), firmwareState{})
	if s.Failed != "" || s.Found == nil || s.Found.Latest.Version != "01.37.01" || s.Found.Newer || s.URL != ref+"24h2.cab" {
		t.Fatalf("HP: %+v, %+v", s, s.Found)
	}
	if got := m.take(); !slices.Equal(got, []string{"hpia.hpcloud.hp.com/ref/8549/8549_64_11.0.25h2.cab 404",
		"hpia.hpcloud.hp.com/ref/8549/8549_64_11.0.24h2.cab"}) {
		t.Errorf("asked %q", got)
	}
	if !slices.Equal(*unpacked, []string{"HP Inc."}) {
		t.Errorf("unpacked %q", *unpacked)
	}
	s = a.readFirmware(t.Context(), s)
	if got := m.take(); s.Failed != "" || !slices.Equal(got, []string{"hpia.hpcloud.hp.com/ref/8549/8549_64_11.0.25h2.cab 404",
		"hpia.hpcloud.hp.com/ref/8549/8549_64_11.0.24h2.cab 304"}) {
		t.Errorf("again: %q, %s", got, s.Failed)
	}
	// The one read before asked next after its own: a reference for 23H2 not taken
	m.set(ref+"23h2.cab", testHPReference)
	hp.Version = "26H2"
	s = a.readFirmware(t.Context(), s)
	if got := m.take(); s.Failed != "" || s.URL != ref+"24h2.cab" || !slices.Equal(got, []string{
		"hpia.hpcloud.hp.com/ref/8549/8549_64_11.0.26h2.cab 404", "hpia.hpcloud.hp.com/ref/8549/8549_64_11.0.24h2.cab 304"}) {
		t.Errorf("the one before: %q, %+v", got, s)
	}

	// No Windows version to look for its reference by: none listed, no error
	hp.Version = ""
	s = a.readFirmware(t.Context(), s)
	if s.Failed != "" || s.Found == nil || s.Found.Latest != nil || s.Found.Maker != "hp" || len(m.take()) != 0 {
		t.Errorf("no version: %+v", s)
	}
	hp.Version = "25H2"
	// A platform without a reference: none listed, no error
	hp.Board = "8550"
	s = a.readFirmware(t.Context(), s)
	m.take()
	if s.Failed != "" || s.Found == nil || s.Found.Latest != nil || s.URL != "" {
		t.Errorf("no reference: %+v", s)
	}

	// Lenovo: its list and its BIOS's descriptor
	sum := sha256.Sum256([]byte(testLenovoDescriptor))
	m.set("https://download.lenovo.com/catalog/20AN_Win10.xml", `<packages><package>`+
		`<location>https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml</location><category>BIOS UEFI</category>`+
		`<checksum type="sha256">`+hex.EncodeToString(sum[:])+`</checksum></package></packages>`)
	m.set("https://download.lenovo.com/pccbbs/mobiles/gluj44us_2_.xml", testLenovoDescriptor)
	lenovo := firmware.Computer{Maker: firmware.Lenovo, Model: "20AN00C1MS", BIOS: "GLET99WW (2.53 )",
		Windows: firmware.Windows{Major: 10, Lang: "en", Bits: 64}}
	a, _ = firmwareAgent(t, m, &lenovo)
	s = a.readFirmware(t.Context(), firmwareState{})
	if s.Failed != "" || s.Found == nil || s.Found.Latest == nil || s.Found.Latest.Version != "2.56" || !s.Found.Newer {
		t.Fatalf("Lenovo: %+v, %s", s.Found, s.Failed)
	}
	if entries, _ := os.ReadDir(filepath.Join(a.Dir, firmwareDir)); len(entries) != 1 || entries[0].Name() != "catalog.xml" {
		t.Errorf("the folder holds %v", entries)
	}
	if s.ETag == "" {
		t.Error("no ETag kept")
	}
	m.take()
	m.etag = `"` + strings.Repeat("x", maxValidator) + `"` // longer than kept
	m.set("https://download.lenovo.com/catalog/20AN_Win10.xml", strings.Replace(m.files["download.lenovo.com/catalog/20AN_Win10.xml"], "<packages>", "<packages> ", 1))
	if s = a.readFirmware(t.Context(), s); s.Failed != "" || s.ETag != "" || s.Modified == "" {
		t.Errorf("a long ETag: %+v", s)
	}
	m.etag = ""
	m.take()

	// A computer of another maker: nothing read, nothing kept
	lenovo = firmware.Computer{BIOS: "1.0"}
	s = a.readFirmware(t.Context(), s)
	if s.Failed != "" || s.Found != nil || len(m.take()) != 0 {
		t.Errorf("another maker: %+v", s)
	}
	if _, err := os.Stat(filepath.Join(a.Dir, firmwareDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder kept: %v", err)
	}
}

func TestFirmwareRefusals(t *testing.T) {
	m := newMakers(t)
	url := "https://downloads.dell.com/catalog/CatalogPC.cab"
	c := firmware.Computer{Maker: firmware.Dell, SKU: "0816", BIOS: "1.38.0"}
	a, _ := firmwareAgent(t, m, &c)
	m.set("https://downloads.dell.com/loop", "redirect:https://downloads.dell.com/loop")
	for body, want := range map[string]string{
		"redirect:https://evil.example/CatalogPC.cab": "a redirect off the maker's host",
		"redirect:http://downloads.dell.com/x.cab":    "a redirect off the maker's host",
		"redirect:https://downloads.dell.com/loop":    "a redirect off the maker's host", // after 5
		"status:500": "500 Internal Server Error",
	} {
		m.set(url, body)
		if s := a.readFirmware(t.Context(), firmwareState{}); !strings.Contains(s.Failed, want) || s.Found != nil {
			t.Errorf("%s: %q", body, s.Failed)
		}
	}
	// a redirect on the host is followed
	m.set(url, "redirect:https://downloads.dell.com/catalog/other.cab")
	m.set("https://downloads.dell.com/catalog/other.cab", testDellCatalog)
	if s := a.readFirmware(t.Context(), firmwareState{}); s.Failed != "" || s.Found.Latest == nil {
		t.Errorf("a redirect on the host: %+v", s)
	}
	// larger than a maker's catalog could be, told or not: nothing left
	for _, body := range []string{"length:" + strconv.Itoa(firmware.MaxCabinet+1), "stream:" + strconv.Itoa(firmware.MaxCabinet+1)} {
		m.set(url, body)
		if s := a.readFirmware(t.Context(), firmwareState{}); !strings.Contains(s.Failed, "more than its maker's catalog could be") {
			t.Errorf("too large, %.10s: %q", body, s.Failed)
		}
		if left, _ := filepath.Glob(filepath.Join(a.Dir, firmwareDir, "download.*")); len(left) != 0 {
			t.Errorf("left: %q", left)
		}
	}
	// a download a power cut left: gone at the next reading
	m.set(url, testDellCatalog)
	os.WriteFile(filepath.Join(a.Dir, firmwareDir, "download.1.tmp"), nil, 0o600)
	if s := a.readFirmware(t.Context(), firmwareState{}); s.Failed != "" {
		t.Errorf("after a power cut: %q", s.Failed)
	}
	if left, _ := filepath.Glob(filepath.Join(a.Dir, firmwareDir, "download.*")); len(left) != 0 {
		t.Errorf("left: %q", left)
	}
	// a cabinet of two files
	unpack := a.Unpack
	a.Unpack = func(ctx context.Context, cabinet, dir string, signers []string) error {
		os.WriteFile(filepath.Join(dir, "other.txt"), nil, 0o600)
		return unpack(ctx, cabinet, dir, signers)
	}
	if s := a.readFirmware(t.Context(), firmwareState{}); s.Failed != "the maker's cabinet holds 2 files, not its catalog alone" {
		t.Errorf("two files: %q", s.Failed)
	}
	a.Unpack = unpack
	// the computer not read
	c.Maker = "fail"
	if s := a.readFirmware(t.Context(), firmwareState{}); s.Failed != "the computer not read: WMI isn't answering" {
		t.Errorf("not read: %q", s.Failed)
	}
	// no unpacking on this system
	c = firmware.Computer{Maker: firmware.Dell, SKU: "0816", BIOS: "1.38.0"}
	m.set(url, testDellCatalog)
	a.Unpack = nil
	if s := a.readFirmware(t.Context(), firmwareState{}); s.Failed == "" {
		t.Error("no unpacking: no error")
	}
}

func TestFirmwareSteps(t *testing.T) {
	m := newMakers(t)
	m.set("https://downloads.dell.com/catalog/CatalogPC.cab", testDellCatalog)
	c := firmware.Computer{Maker: firmware.Dell, SKU: "0816", BIOS: "1.38.0"}
	a, _ := firmwareAgent(t, m, &c)
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	a.Clock = func() time.Time { return t0 }
	isolated := true
	a.Isolated = func() (bool, error) { return isolated, nil }
	// Isolated: nothing read, tried again later
	s, wait := a.firmwareStep(t.Context(), firmwareState{})
	if wait != firmwareRetry || !s.Tried.IsZero() || len(m.take()) != 0 {
		t.Errorf("isolated: %v, %+v", wait, s)
	}
	isolated = false
	s, wait = a.firmwareStep(t.Context(), s)
	if wait != FirmwareEvery || s.Found == nil {
		t.Errorf("read: %v, %+v", wait, s)
	}
	// The waits: when due, at least the least given, a day at most (a clock set back)
	if w := firmwareWait(firmwareState{}, t0, 7*time.Minute); w != 7*time.Minute {
		t.Errorf("never read: %v", w)
	}
	if w := firmwareWait(s, t0.Add(-30*24*time.Hour), time.Minute); w != FirmwareEvery {
		t.Errorf("a clock set back: %v", w)
	}
	if w := firmwareWait(s, t0.Add(23*time.Hour), time.Minute); w != time.Hour {
		t.Errorf("due in an hour: %v", w)
	}
	// What was found before, loaded at the start, is in the first report
	b := &Agent{Dir: a.Dir, Log: a.Log}
	b.loadFirmware()
	if got := b.firmwareNow(); got == nil || !sameJSON(got.Found, s.Found) {
		t.Errorf("loaded: %+v", got)
	}
	if out := b.withNow([]byte(`{"now":{}}`)); !bytes.Contains(out, []byte(`"newer":true`)) {
		t.Errorf("not in the report: %s", out)
	}
	// Read while the inventory is merged (the race detector's)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 50 {
			a.withNow([]byte(`{"now":{}}`))
		}
	}()
	for range 3 {
		s = a.readFirmware(t.Context(), s)
	}
	wg.Wait()
}

func TestFirmwareInInventory(t *testing.T) {
	a := &Agent{Log: slog.New(slog.DiscardHandler)}
	report := `{"inventory":{"system":{"model":"x"}},"now":{"uptime_days":1},"errors":{"disks":"x"}}`
	if got := string(a.withNow([]byte(report))); got != report {
		t.Errorf("nothing read: %s", got)
	}
	found := &agentproto.Firmware{Checked: "2026-12-19T10:00:00Z", Maker: "hp", BIOS: "R70 Ver. 01.30.00"}
	a.firmware.state = &firmwareState{Found: found, Failed: "a 500"}
	var got struct {
		Now    map[string]any `json:"now"`
		Errors map[string]any `json:"errors"`
	}
	if err := json.Unmarshal(a.withNow([]byte(report)), &got); err != nil {
		t.Fatal(err)
	}
	if f, _ := got.Now["firmware"].(map[string]any); f["bios"] != "R70 Ver. 01.30.00" || got.Now["uptime_days"] != 1.0 ||
		got.Errors["firmware"] != "a 500" || got.Errors["disks"] != "x" {
		t.Errorf("merged: %+v", got)
	}
	a.ReadAdapters = func() (map[string]agentproto.Adapter, error) { return nil, errors.New("no adapters") }
	a.firmware.state = &firmwareState{}
	if err := json.Unmarshal(a.withNow([]byte(report)), &got); err != nil || got.Errors["adapters"] != "no adapters" {
		t.Errorf("adapters: %+v, %v", got, err)
	}
}

func TestFirmwareThroughServer(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	a.Inventory = filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(a.Inventory, []byte(`{"version":1,"at":"2026-12-19T12:00:00Z","inventory":{},"now":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a.firmware.state = &firmwareState{Found: &agentproto.Firmware{Checked: "2026-12-19T11:00:00Z", Maker: "dell", BIOS: "1.38.0",
		Latest: &agentproto.FirmwareUpdate{Name: "BIOS", Version: "1.41.0"}, Newer: true}, Failed: "a 500"}
	a.shipInventory(ctx)
	r, _ := srv.Inventory(acme.admin, acme.id, a.Identity.Computer)
	f, _ := r.Now["firmware"].(map[string]any)
	if latest, _ := f["latest"].(map[string]any); f["maker"] != "dell" || f["newer"] != true || latest["version"] != "1.41.0" ||
		r.Errors["firmware"] != "a 500" {
		t.Fatalf("the report: %+v %+v", r.Now, r.Errors)
	}
}

func sameJSON(a, b any) bool {
	x, err1 := json.Marshal(a, json.Deterministic(true))
	y, err2 := json.Marshal(b, json.Deterministic(true))
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}
