package winagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/lechup/wmanager/internal/agentproto"
)

// BitLocker's recovery keys (v1.2, requirement 27; decided 2026-12-05): the recovery passwords of the computer's
// fixed drives (the system drive's too; removable ones, BitLocker To Go, left out: they may be an employee's own),
// read through WMI's Win32_EncryptableVolume by Windows PowerShell, as SYSTEM or an administrator. They come back on
// its output only, which nothing logs: an error names a drive, never a password.

// readKeysScript prints the keys as JSON: {"keys": [{drive, protector, password}], "unread": [drive]}. A drive whose
// keys can't be read (a locked one) is named in unread, so the server keeps what it has of it.
const readKeysScript = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    $keys = @(); $unread = @()
    $ns = 'root\cimv2\Security\MicrosoftVolumeEncryption'
    foreach ($v in @(Get-CimInstance -Namespace $ns -ClassName Win32_EncryptableVolume |
                     Where-Object { $_.DriveLetter -and $_.VolumeType -ne 2 })) {
        $mine = @()
        try {
            $ids = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]3 }
            if ($ids.ReturnValue -ne 0) { throw 'GetKeyProtectors' }
            foreach ($id in @($ids.VolumeKeyProtectorID | Where-Object { $_ })) {
                $p = Invoke-CimMethod -InputObject $v -MethodName GetKeyProtectorNumericalPassword -Arguments @{ VolumeKeyProtectorID = $id }
                if ($p.ReturnValue -ne 0) { throw 'GetKeyProtectorNumericalPassword' }
                $mine += [pscustomobject]@{ drive = [string]$v.DriveLetter; protector = [string]$id; password = [string]$p.NumericalPassword }
            }
            $keys += $mine
        } catch { $unread += [string]$v.DriveLetter }   # a drive not read (locked): the server keeps its keys
    }
    [Console]::Out.Write((ConvertTo-Json -InputObject ([pscustomobject]@{ keys = @($keys); unread = @($unread | Select-Object -Unique) }) -Compress -Depth 4))
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)   # WMI's message: never a password
    exit 1
}
`

// ReadBitLockerKeys reads the recovery passwords of the computer's fixed drives, the protectors' ids in upper case,
// and the drives whose keys couldn't be read.
func ReadBitLockerKeys(ctx context.Context) ([]agentproto.BitLockerKey, []string, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, nil, err
	}
	u := utf16.Encode([]rune(readKeysScript))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := exec.CommandContext(ctx, filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile",
		"-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.Env = powerShellEnv(os.Environ())
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.WaitDelay = 5 * time.Second // after the context ends, however PowerShell's children hold its pipes
	if err := cmd.Run(); err != nil {
		// stderr holds PowerShell's error, which names no password; stdout is never shown
		return nil, nil, fmt.Errorf("%w: %v: %.300s", ErrKeysNotRead, err, strings.TrimSpace(errOut.String()))
	}
	return parseKeys(out.Bytes())
}
