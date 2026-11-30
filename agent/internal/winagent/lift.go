package winagent

import (
	_ "embed"
	"strings"
)

//go:embed lift.ps1
var liftScript string

// liftCommand is the command PowerShell runs to lift the isolation with the record file given ("" for none): the
// built-in script without its BOM (which -EncodedCommand would read as a command's name), no progress records (they
// would come out as CLIXML in its errors).
func liftCommand(file string) string {
	return "$ErrorActionPreference = 'Stop'\r\n$ProgressPreference = 'SilentlyContinue'\r\n" +
		strings.TrimPrefix(liftScript, "\ufeff") + "\r\nDisable-WmIsolation -RecordFile '" +
		strings.ReplaceAll(file, "'", "''") + "'\r\n"
}
