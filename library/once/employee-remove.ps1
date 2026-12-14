# wmanager library: employee-remove, revision 1
# Removes an employee's local account from this computer, with its profile, once they have left (v1.3): only a disabled account with the employee's mark.
# A single job, signed in wmanager-sign, as SYSTEM, after employee-leave (which signs the account out, disables it and copies the profile when the company gave a share), once the copy is done or when the administrator confirms the profile is to go: removing it can't be undone. Its sessions signed out first, the profile removed as Windows does it, then the account; a profile that can't be removed keeps the account. Never an enabled account, one without the employee's mark, the computer's administrator account nor one Windows makes. Needs the payload of v1.3 (lib\Employees.ps1).
# wmanager-job-value: employee [0-9a-f]{32}
# wmanager-job-value: account [^"/\\\[\]:;|=,+*?<>@ .](?:[^"/\\\[\]:;|=,+*?<>@]{0,18}[^"/\\\[\]:;|=,+*?<>@ .])?
# wmanager-job-life: 24h
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
$lib = Join-Path $root 'lib\Employees.ps1'
if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) { Write-Output 'The payload on this computer is too old for employees'' accounts (no lib\Employees.ps1): update it first.'; exit 3 }
. (Join-Path $root 'lib\Accounts.ps1')
. $lib
try {
    Invoke-WmEmployeeRemove -Account $env:WMANAGER_PARAM_ACCOUNT -Employee $env:WMANAGER_PARAM_EMPLOYEE
} catch {
    Write-Output "Not done: $($_.Exception.Message)"
    exit 1
}
