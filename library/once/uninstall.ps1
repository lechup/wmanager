# wmanager library: uninstall, revision 1
# Removes wmanager from this computer (v1.3, 26c): the agent's service and key, wmanager's tasks, the Wi-Fi networks and VPN connections it made, its registry key, what is in C:\ProgramData\wmanager.
# A single job, signed in wmanager-sign, as SYSTEM, before the company is removed from the server. It registers a task \wmanager-uninstall-<id>, which runs `wmanager-agent uninstall -yes` two minutes later (the job's own process would stop with the service) and then deletes itself; a computer off by then runs it once it starts. What stays: the separate administrator account, provisioning's changes (their undo journal goes with the rest), the empty folder C:\ProgramData\wmanager (the administrators', so nobody else makes it again). The uninstall's end is written in Windows' Application log (source wmanager). The run ends with "uninstall started"; the computer then never asks the server again. Needs an agent that takes -yes (v1.3).
# wmanager-job-life: 24h
$ErrorActionPreference = 'Stop'

# The command line cmd.exe runs for the task: the agent's uninstall, then the task deleted (it ends with the agent's
# exit, whatever it is). Paths and the name are refused where cmd.exe would read them as more than a path.
function Get-UninstallCommand {
    param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$Schtasks, [Parameter(Mandatory)][string]$Task)
    foreach ($p in @($Exe, $Schtasks)) {
        if ($p -notmatch '^[A-Za-z]:\\' -or $p -match '["&|<>^%!\r\n]') { throw "not a path to put on a command line: $p" }
    }
    if ($Task -notmatch '^[A-Za-z0-9-]+\z') { throw "not a task's name to put on a command line: $Task" }
    '/d /s /c ""{0}" uninstall -yes -lang en & "{1}" /Delete /TN "\{2}" /F"' -f $Exe, $Schtasks, $Task
}

$exe = Join-Path $env:ProgramFiles 'wmanager\wmanager-agent.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { Write-Output "Not done: no $exe on this computer."; exit 1 }
# An agent that takes -yes (v1.3): an older one answers with its usage, exit code 2. Asked what changes nothing, its
# words on stderr no error (Windows PowerShell stops at them otherwise)
$ErrorActionPreference = 'Continue'
& $exe isolation status -yes *> $null
$probe = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($probe -eq 2) { Write-Output 'The agent on this computer is too old to remove itself (no -yes): update it first.'; exit 3 }
# A name of its own each run: one somebody else made first (any user may make a task at the root) can't stand in its way
$task = 'wmanager-uninstall-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
# Through the Task Scheduler's COM, which answers at once: the ScheduledTasks module may take a minute or more to load
# as SYSTEM (as tried), past the task's start, which would stop this job with the service before it ends
try {
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    $def = $svc.NewTask(0)
    $def.RegistrationInfo.Description = 'wmanager: removes wmanager from this computer, then this task (the library''s uninstall)'
    $def.Principal.LogonType = 5 # a service account: SYSTEM
    $def.Principal.RunLevel = 1  # highest
    $def.Settings.StartWhenAvailable = $true
    $def.Settings.DisallowStartIfOnBatteries = $false
    $def.Settings.StopIfGoingOnBatteries = $false
    $def.Settings.ExecutionTimeLimit = 'PT1H' # past the uninstall's own limits (up to about 30 minutes)
    $a = $def.Actions.Create(0) # a program
    $a.Path = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $a.Arguments = Get-UninstallCommand -Exe $exe -Schtasks (Join-Path $env:SystemRoot 'System32\schtasks.exe') -Task $task
    $t = $def.Triggers.Create(1) # once, in two minutes (the computer's time; when it was off, as it starts)
    $t.StartBoundary = (Get-Date).AddMinutes(2).ToString('s') # culture's separators aside
    # Made new (not over one there), with its own security: SYSTEM's and the administrators' only
    $null = $svc.GetFolder('\').RegisterTaskDefinition($task, $def, 2, 'SYSTEM', $null, 5, 'D:P(A;;FA;;;SY)(A;;FA;;;BA)')
} catch {
    Write-Output "Not done: $($_.Exception.Message)"
    exit 1
}
Write-Output "uninstall started: wmanager is removed from this computer in about 2 minutes, by the task \$task, which then deletes itself. The separate administrator account and provisioning's changes stay; the end is written in Windows' Application log."
