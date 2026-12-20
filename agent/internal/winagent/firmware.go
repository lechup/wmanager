package winagent

import (
	_ "embed"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/lechup/wmanager/agent/internal/firmware"
)

// The makers' BIOS catalogs (v1.4, part 33a): firmware.ps1, built in, run by Windows PowerShell as SYSTEM, reads what
// the catalogs are matched with, and checks and unpacks a maker's cabinet.

//go:embed firmware.ps1
var firmwareScript string

// firmwarePrelude stops at the first error, its message on the error output and exit code 1.
const firmwarePrelude = "$ErrorActionPreference = 'Stop'\r\n$ProgressPreference = 'SilentlyContinue'\r\n" +
	"[Console]::OutputEncoding = [Text.Encoding]::UTF8\r\n"

// computerCommand reads the computer as JSON.
func computerCommand() string {
	return firmwarePrelude + strings.TrimPrefix(firmwareScript, "\ufeff") + "\r\ntry {\r\n" +
		"    [Console]::Out.Write((ConvertTo-Json -InputObject (Read-WmComputer) -Compress))\r\n" +
		"} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\r\n"
}

// expandCommand checks the cabinet's signature, by one of the signers, and unpacks it into dir: the paths and names
// put in as data (base64 of their JSON).
func expandCommand(cabinet, dir string, signers []string) (string, error) {
	b, err := json.Marshal(map[string]any{"cabinet": cabinet, "destination": dir, "signers": signers})
	if err != nil {
		return "", err
	}
	return firmwarePrelude + strings.TrimPrefix(firmwareScript, "\ufeff") + "\r\ntry {\r\n" +
		"    $in = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString(b) +
		"')) | ConvertFrom-Json\r\n" +
		"    Expand-WmCabinet -Cabinet $in.cabinet -Destination $in.destination -Signers @($in.signers)\r\n" +
		"} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\r\n", nil
}

// signedCommand checks a maker's BIOS file's signature, by one of the signers (v1.4, part 33d-1): the path and names
// put in as data.
func signedCommand(file string, signers []string) (string, error) {
	b, err := json.Marshal(map[string]any{"file": file, "signers": signers})
	if err != nil {
		return "", err
	}
	return firmwarePrelude + strings.TrimPrefix(firmwareScript, "\ufeff") + "\r\ntry {\r\n" +
		"    $in = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString(b) +
		"')) | ConvertFrom-Json\r\n" +
		"    Assert-WmSigned -File $in.file -Signers @($in.signers) -What (Split-Path -Leaf $in.file)\r\n" +
		"} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\r\n", nil
}

// maxComputerText is the longest text of the computer taken, in bytes: the SMBIOS's strings are far shorter.
const maxComputerText = 255

// parseComputer reads Read-WmComputer's JSON: its maker as firmware.MakerOf gives it, Windows 11 from build 22000.
func parseComputer(b []byte) (firmware.Computer, error) {
	var r struct {
		Manufacturer string `json:"manufacturer"`
		Model        string `json:"model"`
		SKU          string `json:"sku"`
		Board        string `json:"board"`
		BIOS         string `json:"bios"`
		EC           string `json:"ec"`
		Build        string `json:"build"`
		Edition      string `json:"edition"`
		Version      string `json:"version"`
		Lang         string `json:"lang"`
		Bits         int    `json:"bits"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return firmware.Computer{}, fmt.Errorf("the computer as read: %w", err)
	}
	for _, s := range []string{r.Manufacturer, r.Model, r.SKU, r.Board, r.BIOS, r.EC, r.Build, r.Edition, r.Version, r.Lang} {
		if len(s) > maxComputerText || !utf8.ValidString(s) {
			return firmware.Computer{}, fmt.Errorf("the computer as read: a text of %d bytes, or not UTF-8", len(s))
		}
	}
	c := firmware.Computer{Maker: firmware.MakerOf(r.Manufacturer), Model: r.Model, SKU: r.SKU, Board: r.Board,
		BIOS: r.BIOS, EC: r.EC, Windows: firmware.Windows{Edition: r.Edition, Version: r.Version,
			Lang: strings.ToLower(r.Lang), Bits: r.Bits}}
	if build, err := strconv.Atoi(r.Build); err == nil && build >= 10240 {
		c.Major = 10
		if build >= 22000 {
			c.Major = 11
		}
	}
	return c, nil
}
