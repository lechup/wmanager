# wmanager library: employee-leave, revision 1
# An employee leaving (v1.3): their local account on this computer disabled and signed out, its profile copied to the company's share when the job names one.
# A single job, signed in wmanager-sign, as SYSTEM. The account is disabled at once (no new sign-in), its sessions signed out (what wasn't saved in them is lost) and its other processes ended, automatic sign-in as it off. With a share, the profile is copied by robocopy in backup mode into <share>\<account>-<leave date>\<computer>: one folder for each leaver, one inside for each of their computers, whatever day the copy runs. The share's login is the job's secrets LeaversShareUser and LeaversSharePassword (name both in the job; without them, the computer's own), used by robocopy alone, on the network only. Left out and said: files encrypted by EFS (they stay in the profile on the computer), OneDrive's kept only in the cloud (they stay in the company's Microsoft 365), files marked offline, ones no copy can read, the apps' aliases, the temporary files, OneDrive's program. A copy cut short is gone on with by the next job; files that couldn't be copied are listed and the job fails. The account and its profile stay: employee-remove takes them. Only an account with the employee's mark; never the computer's administrator account nor one Windows makes. Needs the payload of v1.3 (lib\Employees.ps1).
# wmanager-job-value: employee [0-9a-f]{32}
# wmanager-job-value: account [^"/\\\[\]:;|=,+*?<>@ .](?:[^"/\\\[\]:;|=,+*?<>@]{0,18}[^"/\\\[\]:;|=,+*?<>@ .])?
# wmanager-job-value: share (?:\\\\[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\\[^\\/:*?"<>|.\s\pZ\pC][^\\/:*?"<>|\pC]{0,79}(?:\\[^\\/:*?"<>|.\s\pZ\pC][^\\/:*?"<>|\pC]*){0,7})?
# wmanager-job-value: leave_date 20[0-9][0-9]-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])
# wmanager-job-life: 24h

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
$lib = Join-Path $root 'lib\Employees.ps1'
if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) { Write-Output 'The payload on this computer is too old for employees'' accounts (no lib\Employees.ps1): update it first.'; exit 3 }
. (Join-Path $root 'lib\Accounts.ps1')
. $lib
if (-not (Get-Command Invoke-WmEmployeeLeave -ErrorAction SilentlyContinue)) { Write-Output 'The payload on this computer is too old for employee-leave: update it first.'; exit 3 }
# The share's login read, then gone from the environment robocopy would inherit
$shareUser = [string]$env:WMANAGER_SECRET_LEAVERSSHAREUSER
$sharePassword = [string]$env:WMANAGER_SECRET_LEAVERSSHAREPASSWORD
foreach ($v in @('WMANAGER_SECRET_LEAVERSSHAREUSER', 'WMANAGER_SECRET_LEAVERSSHAREPASSWORD')) { [Environment]::SetEnvironmentVariable($v, $null) }
try {
    Invoke-WmEmployeeLeave -Account $env:WMANAGER_PARAM_ACCOUNT -Employee $env:WMANAGER_PARAM_EMPLOYEE -Share ([string]$env:WMANAGER_PARAM_SHARE) `
        -LeaveDate $env:WMANAGER_PARAM_LEAVE_DATE -ShareUser $shareUser -SharePassword $sharePassword
} catch {
    Write-Output "Not done: $($_.Exception.Message)"
    exit 1
}
