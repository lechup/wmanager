package firmware

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFileSigners(t *testing.T) {
	for maker, want := range map[string][]string{Dell: {"Dell Technologies Inc.", "Dell Inc."}, HP: {"HP Inc."},
		Lenovo: {"Lenovo"}, "": nil, "acer": nil} {
		if got := FileSigners(maker); !slices.Equal(got, want) {
			t.Errorf("%q: %q", maker, got)
		}
	}
}

func TestFileName(t *testing.T) {
	for url, want := range map[string]string{
		"https://downloads.dell.com/FOLDER4/1/Latitude_5X90_1.41.0.exe":   "Latitude_5X90_1.41.0.exe",
		"https://ftp.hp.com/pub/softpaq/sp175501-176000/sp175875.exe":     "sp175875.exe",
		"https://download.lenovo.com/pccbbs/mobiles/gluj44us.EXE":         "gluj44us.EXE",
		"https://download.lenovo.com/pccbbs/mobiles/gluj44us.zip":         "",
		"https://download.lenovo.com/pccbbs/mobiles/":                     "",
		"https://download.lenovo.com/pccbbs/mobiles/..exe":                "",
		"https://download.lenovo.com/pccbbs/mobiles/a b.exe":              "",
		"https://download.lenovo.com/pccbbs/mobiles/-r.exe":               "",
		"https://download.lenovo.com/pccbbs/mobiles/con&calc.exe":         "",
		"https://download.lenovo.com/pccbbs/mobiles/x.exe:stream":         "",
		"https://download.lenovo.com/pccbbs/mobiles/gluj44us.exe.exe.exe": "gluj44us.exe.exe.exe",
	} {
		got, err := FileName(Update{URL: url})
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", url, got, err)
		}
	}
}

func TestUnpackArgs(t *testing.T) {
	dir := `C:\ProgramData\wmanager\state\agent\bios-update\unpacked`
	// Dell's runs as it is
	if args, ok, err := UnpackArgs(Dell, Update{}, "Latitude_5X90_1.41.0.exe", dir); args != "" || ok || err != nil {
		t.Errorf("Dell: %q %v %v", args, ok, err)
	}
	// HP's SoftPaq: its own switches
	if args, ok, err := UnpackArgs(HP, Update{Install: `"HpFirmwareUpdRec.exe" -r -b -s`}, "sp175875.exe", dir); args != "/s /e /f "+dir ||
		!ok || err != nil {
		t.Errorf("HP: %q %v %v", args, ok, err)
	}
	// Lenovo's: its extract command, the folder put in
	for extract, want := range map[string]string{
		`gluj44us.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"`:                        `/VERYSILENT /DIR=` + dir + ` /EXTRACT="YES"`,
		`GLUJ44US.EXE /verysilent /dir=%packagepath% /extract="YES"`:                        `/VERYSILENT /DIR=` + dir + ` /EXTRACT="YES"`,
		`"gluj44us.exe" /VERYSILENT /DIR="%PACKAGEPATH%" /EXTRACT=YES`:                      `/VERYSILENT /DIR=` + dir + ` /EXTRACT="YES"`,
		`  gluj44us.exe  /EXTRACT="YES"   /DIR=%PACKAGEPATH% /SUPPRESSMSGBOXES /NORESTART `: `/EXTRACT="YES" /DIR=` + dir + ` /SUPPRESSMSGBOXES /NORESTART`,
		`other.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"`:                           "",
		`gluj44us.exe /VERYSILENT /EXTRACT="YES"`:                                           "",
		`gluj44us.exe /VERYSILENT /DIR=%PACKAGEPATH%`:                                       "",
		`gluj44us.exe /DIR=%PACKAGEPATH% /EXTRACT="YES" /LOG=%PACKAGEPATH%\x.log`:           "",
		`gluj44us.exe /DIR=%PACKAGEPATH% /EXTRACT="YES" & calc.exe`:                         "",
		`gluj44us.exe /DIR=%PACKAGEPATH% /EXTRACT="YES" /X=%TEMP%`:                          "",
		`gluj44us.exe /DIR=C:\Windows /EXTRACT="YES"`:                                       "",
		// The review's: a folder above, a second folder, settings read from elsewhere
		`gluj44us.exe /VERYSILENT /DIR=%PACKAGEPATH%/../../.. /EXTRACT="YES"`:                         "",
		`gluj44us.exe /VERYSILENT /DIR=%PACKAGEPATH% /DIR="../../../Windows/System32" /EXTRACT="YES"`: "",
		`gluj44us.exe /VERYSILENT /DIR=%PACKAGEPATH% /DIR=%PACKAGEPATH% /EXTRACT="YES"`:               "",
		`gluj44us.exe /LOADINF="/Users/Public/x.inf" /DIR=%PACKAGEPATH% /EXTRACT="YES"`:               "",
		// The review of 2026-12-29: letters that are others' in upper case (ſ an S, ı an I)
		`gluj44us.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YEſ"`: "",
		`gluj44us.exe /VERYSıLENT /DIR=%PACKAGEPATH% /EXTRACT="YES"`: "",
		`gluj44us.exe /DıR=%PACKAGEPATH% /EXTRACT="YES"`:             "",
		// Longer than MaxCommand, its switches as they should be
		`gluj44us.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"` + strings.Repeat(" ", 5000): "",
		``: "",
	} {
		args, ok, err := UnpackArgs(Lenovo, Update{Extract: extract}, "gluj44us.exe", dir)
		if want == "" {
			if ok || !errors.Is(err, ErrUnpack) {
				t.Errorf("%q: %q %v %v", extract, args, ok, err)
			}
			continue
		}
		if args != want || !ok || err != nil {
			t.Errorf("%q: %q %v %v", extract, args, ok, err)
		}
	}
	// A folder a command line can't take as it is; a maker without BIOS files
	for _, d := range []string{"", `C:\Program Files\x`, `C:\x"y`, `C:\%TEMP%`} {
		if _, _, err := UnpackArgs(HP, Update{}, "sp1.exe", d); err == nil {
			t.Errorf("%q taken", d)
		}
	}
	if _, _, err := UnpackArgs("acer", Update{}, "x.exe", dir); err == nil {
		t.Error("another maker's taken")
	}
}

func TestUnpacked(t *testing.T) {
	for _, x := range []struct {
		maker string
		code  int
		want  bool
	}{{HP, 0, true}, {HP, 1168, true}, {HP, 87, false}, {Lenovo, 0, true}, {Lenovo, 1168, false}, {Lenovo, 1, false},
		{Dell, 1168, false}} {
		if Unpacked(x.maker, x.code) != x.want {
			t.Errorf("%s %d", x.maker, x.code)
		}
	}
}

func TestInstall(t *testing.T) {
	dir := `C:\ProgramData\wmanager\state\agent\bios-update\unpacked`
	for install, want := range map[string][2]string{
		`"HpFirmwareUpdRec.exe" -r -b -s`:                {"HpFirmwareUpdRec.exe", "-r -b -s"},
		`winuptp.exe -r`:                                 {"winuptp.exe", "-r"},
		`winuptp.exe –r`:                                 {"winuptp.exe", "–r"},
		`%PACKAGEPATH%\winuptp.exe -s`:                   {"winuptp.exe", "-s"},
		`%packagepath%\\winuptp.exe -s -f=%PACKAGEPATH%`: {"winuptp.exe", "-s -f=" + dir},
		`WINUPTP.EXE`:                                    {"WINUPTP.EXE", ""},
		` x64/winuptp64.exe -s `:                         {`x64\winuptp64.exe`, "-s"},
		`"HP Tools\x.exe" -s`:                            {`HP Tools\x.exe`, "-s"},
		`flash.cmd /s`:                                   {},
		`"HpFirmwareUpdRec.exe -r`:                       {},
		`..\..\Windows\notepad.exe`:                      {},
		`%PACKAGEPATH%\..\notepad.exe`:                   {},
		`\Windows\notepad.exe`:                           {},
		`C:\Windows\notepad.exe`:                         {},
		`%SystemRoot%\notepad.exe`:                       {},
		`winuptp.exe -s & calc.exe`:                      {},
		`winuptp.exe -s %TEMP%`:                          {},
		`winuptp.exe $(calc)`:                            {},
		`winuptp.exe -s -f=%PACKAGEPATH%\x.bin`:          {"winuptp.exe", "-s -f=" + dir + `\x.bin`},
		`winuptp.exe -f=%PACKAGEPATH%\..\x.bin`:          {},
		`winuptp.exe -f=../x.bin`:                        {},
		`winuptp.exe -f=C:\x.bin`:                        {},
		`winuptp.exe -f=\\host\x.bin`:                    {},
		`winuptp.exe -f=x\y.bin`:                         {},
		``:                                               {},
		// The review of 2026-12-29: the folder's places in any case, each put in once; letters that are others' in
		// upper case (ı an I, ſ an S, each shorter there) refused, also before a place, where they made it loop
		`winuptp.exe -f=%PackagePath%\x.bin -g=%PACKAGEPATH%`: {"winuptp.exe", "-f=" + dir + `\x.bin -g=` + dir},
		`winuptp.exe -s %PACKAGEPATH%%PACKAGEPATH%`:           {"winuptp.exe", "-s " + dir + dir},
		`x.exe -ſ`:        {},
		`winuptp.exe -sı`: {},
		"winuptp.exe " + strings.Repeat("ı", 13) + " -s -abcdefghijklmn %PACKAGEPATH%":            {},
		"winuptp.exe " + strings.Repeat("ſ", 40) + " %PACKAGEPATH% -abcdefghijklmn %PACKAGEPATH%": {},
		// Longer than MaxCommand: a program's name, its arguments
		strings.Repeat("a", 5000) + ".exe /s":       {},
		"winuptp.exe" + strings.Repeat(" -s", 1700): {},
	} {
		type result struct {
			program, args string
			err           error
		}
		done := make(chan result, 1)
		go func() {
			program, args, err := Install(install, dir)
			done <- result{program, args, err}
		}()
		select {
		case r := <-done:
			if r.program != want[0] || r.args != want[1] || (r.err == nil) != (want[0] != "") {
				t.Errorf("%q: %q %q, %v", install, r.program, r.args, r.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%q: no end", install)
		}
	}
}

func TestInstallArgs(t *testing.T) {
	dir := `C:\ProgramData\wmanager\state\agent\bios-update`
	for _, c := range [][4]string{
		{Dell, "", dir, `/s /l=` + dir + `\dup.log`},
		{HP, "-r -b -s", dir, "-b -s"},
		{HP, "-s /R", dir, "-s"},
		{Lenovo, "-s", dir, "-s"},
		{Lenovo, "–r -s", dir, "-s"},
		{Lenovo, "-s -reboot -f=" + dir + `\x.bin`, dir, "-s -f=" + dir + `\x.bin`},
		{Lenovo, "-rs", dir, "-rs"},
	} {
		if got := InstallArgs(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("%s %q: %q", c[0], c[1], got)
		}
	}
}
