package winagent

import (
	"strings"
	"testing"
)

// The commands that remove the payload's tasks and profiles: no BOM (-EncodedCommand would run it as a command's
// name), the folders quoted as PowerShell reads them.
func TestRemoveCommand(t *testing.T) {
	tasks := removeCommand("tasks", "", "")
	profiles := removeCommand("profiles", `C:\ProgramData\it's`, `C:\ProgramData\it's\lib`)
	for _, c := range []string{tasks, profiles} {
		if strings.Contains(c, bom) || !strings.HasPrefix(c, "$ErrorActionPreference = 'Stop'") ||
			!strings.Contains(c, "function Remove-WmPayloadTasks") || !strings.Contains(c, "function Remove-WmPayloadProfiles") {
			t.Fatalf("the command:\n%s", c)
		}
	}
	if !strings.HasSuffix(tasks, "Remove-WmPayloadTasks\r\n") ||
		!strings.HasSuffix(profiles, `Remove-WmPayloadProfiles -Root 'C:\ProgramData\it''s' -Lib 'C:\ProgramData\it''s\lib'`+"\r\n") {
		t.Fatalf("the calls:\n%s\n%s", tasks, profiles)
	}
	if !strings.HasSuffix(removeCommand("profiles", `C:\x`, ""), `-Lib ''`+"\r\n") {
		t.Fatal("no scripts: an empty -Lib")
	}
}
