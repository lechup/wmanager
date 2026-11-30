package winagent

import (
	"strings"
	"testing"
)

// The command that lifts an isolation: it begins with no BOM (-EncodedCommand would run it as a command's name),
// and quotes the record's path as PowerShell reads it.
func TestLiftCommand(t *testing.T) {
	if !strings.HasPrefix(liftScript, "\ufeff") {
		t.Log("lift.ps1 has no BOM (the payload's scripts keep one)")
	}
	c := liftCommand(`C:\ProgramData\it's\isolation.json`)
	if strings.ContainsRune(c, '\ufeff') {
		t.Fatal("a BOM in the command")
	}
	if !strings.HasPrefix(c, "$ErrorActionPreference = 'Stop'") || !strings.Contains(c, "function Disable-WmIsolation") ||
		!strings.HasSuffix(c, `Disable-WmIsolation -RecordFile 'C:\ProgramData\it''s\isolation.json'`+"\r\n") {
		t.Fatalf("the command:\n%s", c)
	}
}
