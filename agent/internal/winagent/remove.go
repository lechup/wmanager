package winagent

import (
	_ "embed"
	"strings"
)

//go:embed remove.ps1
var removeScript string

// removeCommand is the command PowerShell runs to remove the payload's part named (v1.3, 26c): "tasks" its tasks,
// "tunnels" the VPN tunnels it made, with wmanager's folder root; the built-in script without its BOM (which
// -EncodedCommand would read as a command's name), no progress records (they would come out as CLIXML in its errors).
func removeCommand(part, root string) string {
	c := "$ErrorActionPreference = 'Stop'\r\n$ProgressPreference = 'SilentlyContinue'\r\n" + strings.TrimPrefix(removeScript, "\ufeff") + "\r\n"
	if part == "tasks" {
		return c + "Remove-WmPayloadTasks\r\n"
	}
	return c + "Remove-WmPayloadTunnels -Root '" + strings.ReplaceAll(root, "'", "''") + "'\r\n"
}
