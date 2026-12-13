# wmanager library: employee-join, revision 1
# Makes an employee's local account on this computer, or enables it again for the same employee (v1.3): a standard user without a password until their first sign-in here, where they set their own.
# A single job of the employee's handover, signed in wmanager-sign, as SYSTEM; it lives 2 hours at most, as anyone at the console can take the account until that first sign-in. The account is told by its description, "wmanager:e:" and the employee's id; an account of that name without it is left alone, and the job fails. The computer's minimum password length is raised to min_length (12 to 14) if lower, so the new password can't stay empty. Needs the payload of v1.3 (lib\Employees.ps1).
# wmanager-job-value: employee [0-9a-f]{32}
# wmanager-job-value: account [A-Za-z0-9](?:[A-Za-z0-9._-]{0,18}[A-Za-z0-9_-])?
# wmanager-job-value: full_name .{1,100}
# wmanager-job-value: min_length 1[2-4]
# wmanager-job-life: 2h
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
$lib = Join-Path $root 'lib\Employees.ps1'
if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) { Write-Output 'The payload on this computer is too old for employees'' accounts (no lib\Employees.ps1): update it first.'; exit 3 }
. (Join-Path $root 'lib\Accounts.ps1')
. $lib
try {
    Invoke-WmEmployeeJoin -Account $env:WMANAGER_PARAM_ACCOUNT -FullName $env:WMANAGER_PARAM_FULL_NAME `
        -Employee $env:WMANAGER_PARAM_EMPLOYEE -MinLength ([int]$env:WMANAGER_PARAM_MIN_LENGTH)
} catch {
    Write-Output "Not done: $($_.Exception.Message)"
    exit 1
}
# The inventory read again at once: the server knows the account, its password still to set, from now (the alert
# after 24 hours counts from then)
try {
    . (Join-Path $root 'lib\Inventory.ps1')
    $null = Sync-WmEmployeeAccounts
    $null = Invoke-WmInventory -Hours 0
} catch { Write-Output "The inventory couldn't be read again now ($($_.Exception.Message)): the next hour's run does it." }
