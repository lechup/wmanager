package winagent

import (
	"slices"
	"testing"
)

// Windows PowerShell's environment (the review of 2026-12-29): PSModulePath gone in any case, the rest kept as it was,
// in its order (Windows' "=C:" entries too), what was given unchanged.
func TestPowerShellEnv(t *testing.T) {
	env := []string{"Path=C:\\Windows\\system32", `PSModulePath=C:\Program Files\PowerShell\7\Modules`, "=C:=C:\\",
		"psmodulepath=x", "PSMODULEPATH=y", "PSModulePathX=kept", "WMANAGER_JOB=ab", "SECRET=a=b"}
	given := slices.Clone(env)
	got := powerShellEnv(env)
	want := []string{"Path=C:\\Windows\\system32", "=C:=C:\\", "PSModulePathX=kept", "WMANAGER_JOB=ab", "SECRET=a=b"}
	if !slices.Equal(got, want) {
		t.Errorf("%q, not %q", got, want)
	}
	if !slices.Equal(env, given) {
		t.Errorf("the environment given changed: %q", env)
	}
	if got := powerShellEnv(nil); len(got) != 0 {
		t.Errorf("none: %q", got)
	}
}
