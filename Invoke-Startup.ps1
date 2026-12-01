# Startup scripts (wmanager-Startup task, SYSTEM account, a minute after every start of the computer), from the
# company's state: the scripts in groups/<group>/startup/ of this computer's groups, as SYSTEM, usually before anyone
# signs in, with the secrets they name (# wmanager-secrets:) in their environment only. Uses the agent's verified
# copy. Output goes to the daily log logs\startup-YYYY-MM-DD.log and, through the agent, to Loki.
[CmdletBinding()]
param([string]$Lang)

$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
. (Join-Path $here 'lib\Common.ps1')
. (Join-Path $here 'lib\Choco.ps1')
. (Join-Path $here 'lib\Managed.ps1')
# A computer moved back to a wmanager release without startup scripts keeps this file and its task, but not the code:
# the task goes, quietly, instead of an error at every start
if (-not (Get-Command Invoke-WmStartupScripts -ErrorAction SilentlyContinue)) {
    Unregister-ScheduledTask -TaskPath '\wmanager\' -TaskName 'wmanager-Startup' -Confirm:$false -ErrorAction SilentlyContinue
    exit 0
}
Initialize-WmLanguage -Lang $Lang

# Without wmanager-agent, nothing (lib\Common.ps1): the settings and the content are the company's state's
if (-not (Test-WmAgentMode)) { exit 0 }
$config = @{}

# No lock: a scheduled update that catches up at startup may hold it for long, and these only read the verified copy
Initialize-WmLog 'startup' -Daily
$script:WmManagedQuiet = $true
$failed = $false
try {
    Invoke-WmStartupScripts -Config $config
} catch {
    $failed = $true
    Write-WmLog -Key 'startup.run_failed' -Arguments @(Get-WmErrorText $_) -Level error
} finally {
    if ($script:WmErrors -gt 0) { $failed = $true }
    # Without the network yet, the batch waits in logs\outbox for the next sending
    Send-WmLokiLog -Config $config
}

if ($failed) { exit 1 }
exit 0
