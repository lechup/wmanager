package winagent

import (
	_ "embed"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"strings"

	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/internal/agentproto"
)

//go:embed lost.ps1
var lostScript string

// lostCommand is the command PowerShell runs for a step of a lost computer: the built-in script without its BOM, no
// progress records, the call, and its error's message on the error output with exit code 1.
func lostCommand(call string) string {
	// UTF-8 out: an error in a Polish Windows' words reaches the server as written, not in the console's code page
	return "[Console]::OutputEncoding = [Text.Encoding]::UTF8\r\n$ErrorActionPreference = 'Stop'\r\n$ProgressPreference = 'SilentlyContinue'\r\n" +
		strings.TrimPrefix(lostScript, "\ufeff") + "\r\ntry {\r\n" + call +
		"\r\n} catch {\r\n[Console]::Error.WriteLine($_.Exception.Message)\r\nexit 1\r\n}\r\n"
}

// The calls of the steps.
const (
	callVolume   = "[Console]::Out.Write((ConvertTo-Json -InputObject (Get-WmLostVolume) -Compress))"
	callResume   = "Resume-WmLostVolume"
	callAdd      = "[Console]::Out.Write([string](Add-WmLostRecoveryPassword))"
	callRestart  = "Restart-WmLost"
	callShutdown = "Stop-WmLost"
	callUnlock   = "Unlock-WmLostVolume"
	callClear    = "Clear-WmLostRecoveryPasswords"
	callRecovery = "Enable-WmRecoveryEnvironment"
	callWipe     = "Invoke-WmWipe"
	callNever    = "Lock-WmNeverSent"
)

// callRemove removes the protectors but the recovery passwords kept: each an id as the agent gives them (checked:
// nothing else gets into the command).
func callRemove(keep []string) (string, error) {
	q := make([]string, len(keep))
	for i, id := range keep {
		if !agentproto.ValidProtector(id) {
			return "", fmt.Errorf("not a key protector's id: %.40q", id)
		}
		q[i] = "'" + id + "'"
	}
	return "Remove-WmLostProtectors -Keep @(" + strings.Join(q, ", ") + ")", nil
}

// callForceRecovery forces the recovery with the message, given in base64 (UTF-8): any text it is gets in as data.
func callForceRecovery(message string) string {
	return "Invoke-WmForceRecovery -Message ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
		base64.StdEncoding.EncodeToString([]byte(message)) + "')))"
}

// parseVolume reads Get-WmLostVolume's JSON (a single id may come as a string, none as null).
func parseVolume(b []byte) (agent.LostVolume, error) {
	var raw struct {
		Home       bool           `json:"home"`
		Protection string         `json:"protection"`
		Passwords  jsonStringList `json:"recovery_passwords"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return agent.LostVolume{}, fmt.Errorf("BitLocker's volume as read: %w", err)
	}
	switch raw.Protection {
	case "on", "suspended", "off":
	default:
		return agent.LostVolume{}, fmt.Errorf("BitLocker's protection read as %.20q", raw.Protection)
	}
	for _, id := range raw.Passwords {
		if !agentproto.ValidProtector(id) {
			return agent.LostVolume{}, fmt.Errorf("a recovery password's id read as %.40q", id)
		}
	}
	return agent.LostVolume{Home: raw.Home, Protection: raw.Protection, RecoveryPasswords: raw.Passwords}, nil
}

// jsonStringList is a list of strings PowerShell may write as one string, or null for none.
type jsonStringList []string

func (l *jsonStringList) UnmarshalJSON(b []byte) error {
	if strings.TrimSpace(string(b)) == "null" {
		*l = nil
		return nil
	}
	var one string
	if json.Unmarshal(b, &one) == nil {
		*l = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*l = many
	return nil
}
