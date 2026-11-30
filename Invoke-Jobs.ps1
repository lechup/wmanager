# Group scripts and jobs (wmanager-Jobs task, SYSTEM account, every hour), from the management source:
# - scripts (groups/<group>/scripts/*.ps1) whose content changed since their last successful run;
#   a failed one is tried again after 20 hours, or at once when its content changes;
# - jobs (groups/<group>/jobs/hourly|daily|weekly/*.ps1) whose time has come;
# - with wmanager-agent, the daily inventory (lib\Inventory.ps1).
# Uses the verified copy of the source and fetches a new version at most once every 20 hours (the scheduled
# update fetches too). Output goes to the daily log logs\jobs-YYYY-MM-DD.log and to Loki.
[CmdletBinding()]
param([string]$Lang)

$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
. (Join-Path $here 'lib\Common.ps1')
. (Join-Path $here 'lib\Choco.ps1')
. (Join-Path $here 'lib\Managed.ps1')
. (Join-Path $here 'lib\Task.ps1')
. (Join-Path $here 'lib\Inventory.ps1')
Initialize-WmLanguage -Lang $Lang

$config = Import-WmConfig (Join-Path $here 'provision.config.psd1')
try {
    if (-not (Get-WmManagementSettings $config)) { exit 0 }
} catch {
    Write-Host (Get-WmText 'jobs.management_settings_error' @(Get-WmErrorText $_))
    exit 1
}

# Provisioning or the scheduled update is busy (and may be replacing state\managed): the next hour tries again
$lock = Enter-WmLock
if (-not $lock) { exit 0 }

Initialize-WmLog 'jobs' -Daily
# With wmanager-agent, once a day: the inventory, for the agent to give the server (also while the copy waits for its
# first state: the panel shows the computer's inventory before a state lists it)
$null = Invoke-WmStep 'step.inventory' { Invoke-WmInventory -Hours 20 }
# The agent's copy has no state now: nothing runs, and the jobs' state, their times and the event tasks stay as they
# are for the state to come
if (Test-WmAgentWaiting) {
    Write-WmLog -Key 'managed.agent_waiting' -Level warn
    Send-WmLokiLog -Config $config   # for the agent to give the server, with the inventory's warnings
    Exit-WmLock $lock
    exit 0
}
$script:WmManagedQuiet = $true
$failed = $false
try {
    $content = Get-WmManagedContent -Config $config -CachedOnly:(-not (Test-WmManagedRefreshDue -Hours 20))
    $null = Invoke-WmStep 'step.group_scripts' { Invoke-WmGroupScripts -Config $config -RetryFailedAfterHours 20 }
    $null = Invoke-WmStep 'step.group_jobs' { Invoke-WmGroupJobs -Config $config -Content $content }
    # The jobs with a time start at it: their times as triggers of this task
    $null = Invoke-WmStep 'step.jobs_times' { Sync-WmJobsTaskTimes -Times (Get-WmJobTimes -Content $content) }
    # The event scripts start at their events: a task for each, as the source says
    $null = Invoke-WmStep 'step.event_tasks' { Sync-WmEventTasks -Wanted (Get-WmEventTaskList -Content $content) }
    if ($script:WmScriptsNeedReboot) {
        Set-WmRebootFlag
        Write-WmLog -Key 'jobs.reboot_needed'
        Start-WmNotifyTask
    }
} catch {
    $failed = $true
    Write-WmLog -Key 'jobs.run_failed' -Arguments @(Get-WmErrorText $_) -Level error
} finally {
    if ($script:WmErrors -gt 0) { $failed = $true }
    Send-WmLokiLog -Config $config
    Exit-WmLock $lock
}

if ($failed) { exit 1 }
exit 0
