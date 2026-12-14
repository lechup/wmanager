# wmanager library: employee-adopt, revision 1
# Makes an existing local account of this computer an employee's (v1.3): the employee's mark on it, a standard user; one without a password is asked for one at its next sign-in.
# A single job, signed in wmanager-sign, as SYSTEM, for the staff from before v1.3, so that their leaving works on their accounts. The account's password stays; one without a password (told without trying a sign-in) gets "change the password at the next sign-in", and the computer's minimum password length is raised to min_length (12 to 14) if lower. An administrator becomes a standard user, noted for Restore-Backup.ps1, only while the computer's administrator account (the state's admin_account) is there, enabled, in Administrators: otherwise the job refuses and changes nothing. Never the computer's administrator account, one Windows makes, an account of Microsoft or Entra ID, nor another employee's. Needs the payload of v1.3 (lib\Employees.ps1).
# wmanager-job-value: employee [0-9a-f]{32}
# wmanager-job-value: account [^"/\\\[\]:;|=,+*?<>@ .](?:[^"/\\\[\]:;|=,+*?<>@]{0,18}[^"/\\\[\]:;|=,+*?<>@ .])?
# wmanager-job-value: min_length 1[2-4]
# wmanager-job-life: 24h
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
$lib = Join-Path $root 'lib\Employees.ps1'
if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) { Write-Output 'The payload on this computer is too old for employees'' accounts (no lib\Employees.ps1): update it first.'; exit 3 }
. (Join-Path $root 'lib\Accounts.ps1')
. $lib
try {
    Invoke-WmEmployeeAdopt -Account $env:WMANAGER_PARAM_ACCOUNT -Employee $env:WMANAGER_PARAM_EMPLOYEE -MinLength ([int]$env:WMANAGER_PARAM_MIN_LENGTH)
} catch {
    Write-Output "Not done: $($_.Exception.Message)"
    exit 1
}
Write-Output 'The panel shows the account within the hour, as the next hourly run reads the inventory again.'
