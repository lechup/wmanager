package winagent

import (
	"encoding/base64"
	"encoding/json/v2"
	"regexp"
	"strings"
	"testing"

	"github.com/lechup/wmanager/agent/internal/firmware"
)

func TestParseComputer(t *testing.T) {
	c, err := parseComputer([]byte(`{"manufacturer":"LENOVO","model":"20AN00C1MS","sku":"LENOVO_MT_20AN","board":"20AN00C1MS",` +
		`"bios":"GLET99WW (2.53 )","ec":"1.13","build":"26100","edition":"Professional","version":"24H2","lang":"PL","bits":64}`))
	want := firmware.Computer{Maker: firmware.Lenovo, Model: "20AN00C1MS", SKU: "LENOVO_MT_20AN", Board: "20AN00C1MS",
		BIOS: "GLET99WW (2.53 )", EC: "1.13", Windows: firmware.Windows{Major: 11, Edition: "Professional", Version: "24H2", Lang: "pl", Bits: 64}}
	if err != nil || c != want {
		t.Fatalf("%+v, %v", c, err)
	}
	for build, major := range map[string]int{"19045": 10, "22000": 11, "10240": 10, "9600": 0, "": 0, "x": 0} {
		c, err := parseComputer([]byte(`{"manufacturer":"Dell Inc.","build":"` + build + `"}`))
		if err != nil || c.Major != major || c.Maker != firmware.Dell {
			t.Errorf("build %q: %+v, %v", build, c, err)
		}
	}
	for _, bad := range []string{`not json`, `{"model":"` + strings.Repeat("x", 256) + `"}`, `{"bios":"\ud800"}`} {
		if _, err := parseComputer([]byte(bad)); err == nil {
			t.Errorf("%.40s: taken", bad)
		}
	}
}

func TestFirmwareCommands(t *testing.T) {
	if s := computerCommand(); !strings.Contains(s, "Read-WmComputer)") || strings.Contains(s, "\ufeff") ||
		!strings.HasPrefix(s, "$ErrorActionPreference = 'Stop'") {
		t.Errorf("the computer's: %.200s", s)
	}
	s, err := expandCommand(`C:\ProgramData\wmanager\agent\firmware\catalog.cab`, `C:\x 'y`, []string{"HP Inc."})
	if err != nil || !strings.Contains(s, "Expand-WmCabinet -Cabinet $in.cabinet") {
		t.Fatalf("%v", err)
	}
	m := regexp.MustCompile(`FromBase64String\('([A-Za-z0-9+/=]+)'\)`).FindStringSubmatch(s)
	if m == nil {
		t.Fatal("no data")
	}
	b, _ := base64.StdEncoding.DecodeString(m[1])
	var in struct {
		Cabinet, Destination string
		Signers              []string
	}
	if err := json.Unmarshal(b, &in, json.MatchCaseInsensitiveNames(true)); err != nil || in.Destination != `C:\x 'y` ||
		in.Signers[0] != "HP Inc." || !strings.HasSuffix(in.Cabinet, `catalog.cab`) {
		t.Errorf("the data: %+v, %v", in, err)
	}

	// A BIOS update's file (part 33d-1): its path and signers as data, its name saying what
	s, err = signedCommand(`C:\ProgramData\wmanager\state\agent\bios-update\x'; calc.exe`, []string{"Lenovo"})
	if err != nil || !strings.Contains(s, "Assert-WmSigned -File $in.file -Signers @($in.signers) -What (Split-Path -Leaf $in.file)") ||
		strings.Contains(s, "calc.exe") || strings.Contains(s, "\ufeff") || !strings.HasPrefix(s, "$ErrorActionPreference = 'Stop'") {
		t.Fatalf("%v: %.300s", err, s)
	}
	m = regexp.MustCompile(`FromBase64String\('([A-Za-z0-9+/=]+)'\)`).FindStringSubmatch(s)
	b, _ = base64.StdEncoding.DecodeString(m[1])
	var f struct {
		File    string
		Signers []string
	}
	if err := json.Unmarshal(b, &f, json.MatchCaseInsensitiveNames(true)); err != nil || !strings.HasSuffix(f.File, `x'; calc.exe`) ||
		len(f.Signers) != 1 || f.Signers[0] != "Lenovo" {
		t.Errorf("the data: %+v, %v", f, err)
	}
}
