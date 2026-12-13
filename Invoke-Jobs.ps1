# Group scripts and jobs (wmanager-Jobs task, SYSTEM account, every hour), from the company's state wmanager-agent
# applied (lib\Managed.ps1):
# - scripts (groups/<group>/scripts/*.ps1) whose content changed since their last successful run;
#   a failed one is tried again after 20 hours, or at once when its content changes;
# - jobs (groups/<group>/jobs/hourly|daily|weekly/*.ps1) whose time has come;
# - the daily inventory (lib\Inventory.ps1), and the security audit on (lib\Audit.ps1, v1.2);
# - "password required" and "the password never expires" on employees' accounts that have a password of their own
#   (lib\Employees.ps1, v1.3), the inventory read again when one changed.
# Output goes to the daily log logs\jobs-YYYY-MM-DD.log and, through the agent, to Loki.
[CmdletBinding()]
param([string]$Lang)

$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
. (Join-Path $here 'lib\Common.ps1')
. (Join-Path $here 'lib\Choco.ps1')
. (Join-Path $here 'lib\Managed.ps1')
. (Join-Path $here 'lib\Task.ps1')
. (Join-Path $here 'lib\Inventory.ps1')
. (Join-Path $here 'lib\Audit.ps1')
. (Join-Path $here 'lib\Employees.ps1')
Initialize-WmLanguage -Lang $Lang

# Without wmanager-agent, nothing (lib\Common.ps1): the settings and the content are the company's state's
if (-not (Test-WmAgentMode)) { exit 0 }
$config = @{}

# Provisioning or the scheduled update is busy (and may be replacing state\managed): the next hour tries again
$lock = Enter-WmLock
if (-not $lock) { exit 0 }

Initialize-WmLog 'jobs' -Daily
# Employees' accounts (v1.3): "password required" and "the password never expires" once one has a password of its own
$script:WmEmployeesChanged = $false
$null = Invoke-WmStep 'step.employees' { $script:WmEmployeesChanged = Sync-WmEmployeeAccounts }
# With wmanager-agent, once a day: the inventory, for the agent to give the server (also while the copy waits for its
# first state: the panel shows the computer's inventory before a state lists it); now after an employee's account
# changed, whose state is kept once it is written (a failed one: read again the next hour)
$inventoryRead = Invoke-WmStep 'step.inventory' { Invoke-WmInventory -Hours $(if ($script:WmEmployeesChanged) { 0 } else { 20 }) }
if ($script:WmEmployeesChanged -and $inventoryRead) { $null = Invoke-WmStep 'step.employees' { Save-WmEmployeeAccounts } }
# The security audit wmanager-agent reads events of, on again where a policy turned it off (v1.2)
$null = Invoke-WmStep 'step.audit' { Enable-WmSecurityAudit }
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
    $content = Get-WmManagedContent -Config $config
    $null = Invoke-WmStep 'step.group_scripts' { Invoke-WmGroupScripts -Config $config -RetryFailedAfterHours 20 }
    $null = Invoke-WmStep 'step.group_jobs' { Invoke-WmGroupJobs -Config $config -Content $content }
    # The jobs with a time start at it: their times as triggers of this task
    $null = Invoke-WmStep 'step.jobs_times' { Sync-WmJobsTaskTimes -Times (Get-WmJobTimes -Content $content) }
    # The event scripts start at their events: a task for each, as the state says
    $null = Invoke-WmStep 'step.event_tasks' { Sync-WmEventTasks -Wanted (Get-WmEventTaskList -Content $content) }
    if ($script:WmScriptsNeedReboot) {
        Set-WmRebootFlag -Restart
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
