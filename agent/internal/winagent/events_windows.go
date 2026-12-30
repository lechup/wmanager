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

	"github.com/lechup/wmanager/agent/internal/agent"
)

// ReadSecurityEvents reads the security events after the bookmarks, at most max (agent.Agent.ReadEvents).
func ReadSecurityEvents(ctx context.Context, bookmarks map[string]int64, max int) (agent.EventsRead, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return agent.EventsRead{}, err
	}
	script, err := eventsCommand(bookmarks, max)
	if err != nil {
		return agent.EventsRead{}, err
	}
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := exec.CommandContext(ctx, filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NoProfile",
		"-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.Env = powerShellEnv(os.Environ())
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return agent.EventsRead{}, fmt.Errorf("reading the security events: %v: %.300s", err, strings.TrimSpace(errOut.String()))
	}
	read, err := parseEvents(out.Bytes())
	read.Events = dropOwnClears(read.Events, ownClearTimes()) // the statistics' own clears of the print log
	return read, err
}
