package winagent

import (
	"os"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/agent"
)

// TestNoticeTrial is the trial of the restart's notice (v1.1, requirement 34) on a Windows with a person signed in
// at its screen, run as SYSTEM as the agent is (only with WMANAGER_NOTICE_TRIAL=1; the payload's
// Show-RestartNotice.ps1, lib\Lang.ps1 and lang\ in C:\ProgramData\wmanager): the notice shown in the person's
// session as the agent shows it, then their choice taken as the agent takes it, or none until its time is up.
// WMANAGER_NOTICE_PAST=1: past the deadline, no postponing offered.
func TestNoticeTrial(t *testing.T) {
	if os.Getenv("WMANAGER_NOTICE_TRIAL") != "1" {
		t.Skip("the trial of the notice: WMANAGER_NOTICE_TRIAL=1, as SYSTEM, a person signed in")
	}
	n := &Notice{Dir: `C:\ProgramData\wmanager\state\agent`}
	if err := os.MkdirAll(`C:\ProgramData\wmanager\state`, 0o755); err != nil { // the agent's install makes it
		t.Fatal(err)
	}
	now := time.Now()
	nt := agent.Notice{RestartAt: now.Add(3 * time.Minute), NextWindow: now.Add(24 * time.Hour)}
	if os.Getenv("WMANAGER_NOTICE_PAST") != "1" {
		nt.Deadline = now.Add(72 * time.Hour)
	}
	if err := n.Show(nt); err != nil {
		t.Fatal(err)
	}
	t.Logf("the notice shown: the restart at %s", nt.RestartAt.Format(time.TimeOnly))
	for time.Now().Before(nt.RestartAt.Add(20 * time.Second)) {
		if c, ok := n.Choice(); ok {
			t.Logf("the person's choice: %s", c)
			n.End()
			return
		}
		time.Sleep(time.Second)
	}
	t.Log("no choice: the notice's time is up (the agent restarts now)")
	n.End()
}
