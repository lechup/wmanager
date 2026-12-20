package firmware

import (
	"errors"
	"slices"
	"testing"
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
		`gluj44us.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"`:     `/VERYSILENT /DIR=` + dir + ` /EXTRACT="YES"`,
		`GLUJ44US.EXE /verysilent /dir=%packagepath% /extract="YES"`:     `/verysilent /dir=` + dir + ` /extract="YES"`,
		`"gluj44us.exe" /VERYSILENT /DIR="%PACKAGEPATH%" /EXTRACT="YES"`: `/VERYSILENT /DIR="` + dir + `" /EXTRACT="YES"`,
		`  gluj44us.exe /DIR=%PACKAGEPATH%  `:                            `/DIR=` + dir,
		`other.exe /VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"`:        "",
		`gluj44us.exe /VERYSILENT /EXTRACT="YES"`:                        "",
		`gluj44us.exe /DIR=%PACKAGEPATH% /LOG=%PACKAGEPATH%\x.log`:       "",
		`gluj44us.exe /DIR=%PACKAGEPATH% & calc.exe`:                     "",
		`gluj44us.exe /DIR=%PACKAGEPATH% /X=%TEMP%`:                      "",
		`gluj44us.exe /DIR=C:\Windows %PACKAGEPATH%`:                     "",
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
		``:                                               {},
	} {
		program, args, err := Install(install, dir)
		if program != want[0] || args != want[1] || (err == nil) != (want[0] != "") {
			t.Errorf("%q: %q %q, %v", install, program, args, err)
		}
	}
}
