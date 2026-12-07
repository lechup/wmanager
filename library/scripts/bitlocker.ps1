# wmanager library: bitlocker, revision 1
# BitLocker on the system drive with the TPM only, XTS-AES 256, its recovery password on the server before protection.
#
# Group script (v1.2, requirement 27): wmanager runs it as SYSTEM, and again at the next run while it isn't done (exit
# 75: a drive being decrypted, a key not yet on the server). The system drive's recovery password goes to the server
# first (wmanager-agent bitlocker-keys; only the company's administrators see it, each showing in the audit log),
# then BitLocker is turned on with the TPM (Windows starts by itself), XTS-AES 256, the used space only. A drive
# encrypted with another method (Windows' device encryption, XTS-AES 128) is decrypted first, then encrypted again:
# hours, the drive unprotected meanwhile. Windows Home can't turn BitLocker on: its device encryption is finished
# instead (its key on the server, the TPM, protection on), XTS-AES 128. No TPM ready: nothing turned on (an error).
# BitLocker set by Group Policy or another MDM is left to it, its keys given. Removable drives are left alone.
# Removing the item leaves BitLocker on (turning it off is a job). Needs the payload of v1.2 (lib\BitLocker.ps1).
$ErrorActionPreference = 'Stop'

# --- Settings -----------------------------------------------------------------------------------------------
$FixedDrives      = $false   # $true: fixed data drives too (XTS-AES 256, unlocked with the system drive)
$LockoutThreshold = 0        # failed sign-ins before Windows restarts into BitLocker's recovery (0: as Windows has it)
# ------------------------------------------------------------------------------------------------------------

$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
$lib = Join-Path $root 'lib\BitLocker.ps1'
if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) { Write-Output 'The payload on this computer is too old for BitLocker (no lib\BitLocker.ps1): update it first.'; exit 1 }
. $lib
$out = @(Invoke-WmBitLockerItem -FixedDrives $FixedDrives -LockoutThreshold $LockoutThreshold)   # its lines, then its exit code
$out | Select-Object -SkipLast 1
exit [int]$out[-1]
