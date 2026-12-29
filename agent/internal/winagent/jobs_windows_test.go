package winagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/agent"
)

// A SYSTEM job's working folder (the review of 2026-12-29): the agent's own jobs\work, SYSTEM's and the
// administrators' only, not the system's temp folder, which users may write to on older Windows; a program the script
// starts by name through cmd.exe is Windows' own, not a file of that name put in the temp folder.
func TestJobRunnerWorkFolder(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "wmanager", "state", "agent")
	if err := ensureUnder(base, dir); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(os.TempDir(), "whoami.cmd")
	if err := os.WriteFile(planted, []byte("@echo planted-marker\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(planted)
	r := &JobRunner{Dir: dir}
	var out strings.Builder
	code, err := r.Run(context.Background(), agent.JobRun{ID: strings.Repeat("ab", 16), RunAs: "system", Limit: time.Minute,
		Script: []byte("(Get-Location).Path\r\ncmd /c whoami\r\n")}, func(s string) { out.WriteString(s) })
	if err != nil || code == nil || *code != 0 {
		t.Fatalf("the job: %v %v, %q", code, err, out.String())
	}
	text := strings.ToLower(out.String())
	if !strings.Contains(text, strings.ToLower(filepath.Join("agent", "jobs", "work"))) {
		t.Errorf("its working folder isn't the agent's jobs\\work: %q", out.String())
	}
	if strings.Contains(text, "planted-marker") {
		t.Errorf("a file put in the temp folder ran: %q", out.String())
	}
	if err := onlyAdminsMay(filepath.Join(dir, "jobs", "work")); err != nil {
		t.Errorf("the working folder: %v", err)
	}
}
