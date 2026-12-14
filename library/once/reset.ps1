# wmanager library: reset, revision 1
# Resets Windows on this computer, "remove everything" (v1.3): its accounts, apps and files gone, Windows installed again from the computer itself.
# A single job, signed in wmanager-sign, as SYSTEM, for a computer to go to someone new (after employee-leave and its copy). The server marks the computer as being reset when the run starts: its BitLocker keys deleted, none taken while the mark stands; a reset that doesn't start takes the mark off. Windows restarts into the reset a few seconds after the call, so the run's end may never come; the computer comes back as a new one, enrolled again by a person at the console. Needs the payload of v1.3 (lib\Employees.ps1).
# wmanager-job-life: 24h
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
$lib = Join-Path $root 'lib\Employees.ps1'
if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) { Write-Output 'The payload on this computer is too old for a reset (no lib\Employees.ps1): update it first.'; exit 3 }
. $lib
if (-not (Get-Command Invoke-WmWindowsReset -ErrorAction SilentlyContinue)) { Write-Output 'The payload on this computer is too old for a reset: update it first.'; exit 3 }
try {
    Invoke-WmWindowsReset
} catch {
    Write-Output "Not done: $($_.Exception.Message)"
    exit 1
}
