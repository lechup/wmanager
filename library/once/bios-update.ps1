# wmanager library: bios-update, revision 1
# Updates the computer's BIOS (v1.4): the newest of its maker's catalog (Dell, HP, Lenovo), fetched and checked against the catalog by the agent, installed by the maker's own tool at the end of the restart's notice in the maintenance window.
# A single job, signed in wmanager-sign for chosen computers; its value when: window (the next maintenance window) or now (its notice at once, outside the window too). Runs as SYSTEM. The notice is the restart's, with its choices (a postponement postpones the BIOS update too); installed only on mains power, BitLocker suspended for the restart. Give it 30 minutes as its limit with now: the update is fetched in the job.
# wmanager-job-value: when (?:window|now)
$ErrorActionPreference = 'Stop'
$lib = Join-Path $env:ProgramData 'wmanager\lib'
if (-not (Test-Path -LiteralPath (Join-Path $lib 'BiosUpdate.ps1') -PathType Leaf)) { Write-Output 'The payload on this computer is too old to update its BIOS (no lib\BiosUpdate.ps1): update it first.'; exit 3 }
. (Join-Path $lib 'Common.ps1')
. (Join-Path $lib 'BiosUpdate.ps1')
$out = @(Invoke-WmBiosUpdateItem -When $env:WMANAGER_PARAM_WHEN)   # its lines, then its exit code
$out | Select-Object -SkipLast 1
exit [int]$out[-1]
