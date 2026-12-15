package winagent

import (
	"strings"
	"testing"
)

// The commands that remove the payload's tasks and tunnels: no BOM (-EncodedCommand would run it as a command's
// name), the folder quoted as PowerShell reads it.
func TestRemoveCommand(t *testing.T) {
	tasks, tunnels := removeCommand("tasks", ""), removeCommand("tunnels", `C:\ProgramData\it's`)
	for _, c := range []string{tasks, tunnels} {
		if strings.ContainsRune(c, '\ufeff') || !strings.HasPrefix(c, "$ErrorActionPreference = 'Stop'") ||
			!strings.Contains(c, "function Remove-WmPayloadTasks") || !strings.Contains(c, "function Remove-WmPayloadTunnels") {
			t.Fatalf("the command:\n%s", c)
		}
	}
	if !strings.HasSuffix(tasks, "Remove-WmPayloadTasks\r\n") ||
		!strings.HasSuffix(tunnels, `Remove-WmPayloadTunnels -Root 'C:\ProgramData\it''s'`+"\r\n") {
		t.Fatalf("the calls:\n%s\n%s", tasks, tunnels)
	}
}
