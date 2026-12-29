package winagent

import "strings"

// powerShellEnv is env (as os.Environ or a person's token gives it) for Windows PowerShell 5.1, which the agent starts
// for the payload's scripts, the jobs and actions and its own reads: without PSModulePath, whatever its case, the rest
// as it is. One inherited from PowerShell 7 (the installer started from its window, a test from its shell) puts
// PowerShell 7's modules first, and Windows PowerShell then misses its own cmdlets (Import-PowerShellDataFile, with
// which lib\Lang.ps1 reads its catalogs: no payload script starts). Without it Windows PowerShell builds its own from
// the machine's and the user's settings, a person's own module folders included.
func powerShellEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if k, _, _ := strings.Cut(kv, "="); !strings.EqualFold(k, "PSModulePath") {
			out = append(out, kv)
		}
	}
	return out
}
