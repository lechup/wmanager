package winagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/agent/internal/firmware"
)

// firmwareWait is the longest a run of firmware.ps1 takes: Dell's catalog unpacked is 58 MB.
const firmwareWait = 5 * time.Minute

// ReadComputer reads what the makers' catalogs are matched with (v1.4, part 33a).
func ReadComputer(ctx context.Context) (firmware.Computer, error) {
	out, err := runFirmware(ctx, computerCommand())
	if err != nil {
		return firmware.Computer{}, err
	}
	return parseComputer(out)
}

// UnpackCabinet checks a maker's cabinet's Authenticode signature with Windows, its signer one of those named, and
// unpacks it into dir with expand.exe (v1.4, part 33a).
func UnpackCabinet(ctx context.Context, cabinet, dir string, signers []string) error {
	script, err := expandCommand(cabinet, dir, signers)
	if err != nil {
		return err
	}
	_, err = runFirmware(ctx, script)
	return err
}

// runFirmware runs a script of firmware.ps1's by Windows PowerShell: its output, or its error's message.
func runFirmware(ctx context.Context, script string) ([]byte, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, firmwareWait)
	defer cancel()
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := exec.CommandContext(ctx, filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile",
		"-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%v: %.300s", err, strings.TrimSpace(errOut.String()))
	}
	return out.Bytes(), nil
}
