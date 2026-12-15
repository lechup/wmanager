package winagent

import (
	_ "embed"
	"strings"
)

//go:embed remove.ps1
var removeScript string

// removeCommand is the command PowerShell runs to remove the payload's part named (v1.3, 26c): "tasks" its tasks,
// "profiles" the network profiles it made, with wmanager's folder root and the payload's scripts lib ("": none run);
// the built-in script without its BOM (which -EncodedCommand would read as a command's name), no progress records
// (they would come out as CLIXML in its errors).
func removeCommand(part, root, lib string) string {
	c := "$ErrorActionPreference = 'Stop'\r\n$ProgressPreference = 'SilentlyContinue'\r\n" + strings.TrimPrefix(removeScript, bom) + "\r\n"
	if part == "tasks" {
		return c + "Remove-WmPayloadTasks\r\n"
	}
	return c + "Remove-WmPayloadProfiles -Root " + quote(root) + " -Lib " + quote(lib) + "\r\n"
}

const bom = "\xef\xbb\xbf"

// quote is a string as PowerShell reads it in single quotes.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
