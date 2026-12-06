# wmanager library: bitlocker-new-key, revision 1
# Changes BitLocker's recovery keys after one was shown (v1.2): a new recovery password for each drive that has one, given to the server, then the older ones removed.
# A single job, signed in wmanager-sign; the panel prepares it right after a key is shown (decided 2026-12-05). Runs as SYSTEM. The older keys go only once the server holds every new one: until then both work. It says the keys' ids, never a key.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
$lib = Join-Path $root 'lib\BitLocker.ps1'
if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) { Write-Output 'The payload on this computer is too old to change its recovery keys (no lib\BitLocker.ps1): update it first.'; exit 3 }
. $lib
$out = @(Invoke-WmBitLockerNewKey)   # its lines, then its exit code
$out | Select-Object -SkipLast 1
exit [int]$out[-1]
