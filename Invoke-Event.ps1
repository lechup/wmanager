# Event scripts (the wmanager-Event-<group>+<name>-<n> tasks, SYSTEM account, at the event a script names), from the
# company's state: the script groups/<group>/events/<name>.ps1 of this computer's groups, as SYSTEM, with the secrets
# it names (# wmanager-secrets:) in its environment only, and the event that started it. Uses the agent's verified
# copy. Output goes to the daily log logs\events-YYYY-MM-DD.log and, through the agent, to Loki.
# -Script: group/name; -Key: which of the script's events (lib\Managed.ps1, Get-WmEventKey); -Record and -Log: the
# event's record number and log, which Task Scheduler fills in for an event of a log; -Session: a lock or unlock.
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Script, [string]$Key = '', [string]$Record = '', [string]$Log = '',
      [switch]$Session, [string]$Lang)

$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
. (Join-Path $here 'lib\Common.ps1')
. (Join-Path $here 'lib\Choco.ps1')
. (Join-Path $here 'lib\Managed.ps1')
# The tasks of the event scripts go, quietly, instead of starting this at every event for nothing
function Remove-EventTasks {
    Get-ScheduledTask -TaskPath '\wmanager\' -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'wmanager-Event-*' } |
        Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
}
# A computer moved back to a wmanager release without event scripts keeps this file and the tasks, but not the code
if (-not (Get-Command Invoke-WmEventScript -ErrorAction SilentlyContinue)) { Remove-EventTasks; exit 0 }
Initialize-WmLanguage -Lang $Lang

# Without wmanager-agent, nothing (lib\Common.ps1), and no wmanager-Jobs run removes the tasks any more
if (-not (Test-WmAgentMode)) { Remove-EventTasks; exit 0 }
$config = @{}

# No lock: the scheduled update may hold it for long, and these only read the verified copy
Initialize-WmLog 'events' -Daily
$script:WmManagedQuiet = $true
$failed = $false
try {
    Invoke-WmEventScript -Config $config -Name $Script -Key $Key -Record $Record -Log $Log -Session:$Session
} catch {
    $failed = $true
    Write-WmLog -Key 'events.run_failed' -Arguments @($Script, (Get-WmErrorText $_)) -Level error
} finally {
    if ($script:WmErrors -gt 0) { $failed = $true }
    Send-WmLokiLog -Config $config
}

if ($failed) { exit 1 }
exit 0
