# BitLocker (v1.2, requirement 27, docs/v1.2.md "27 BitLocker with key escrow"): the recovery keys' change after one
# was shown (27b), run as a signed single job (library\once\bitlocker-new-key.ps1, as SYSTEM).
#
# A new recovery password for each drive that has one (the system drive, fixed data drives; removable ones left
# alone), all of them given to the server by the agent (wmanager-agent bitlocker-keys), and the older ones removed
# only once the server holds every new one: a key read out on the phone stops working, and an older key goes only
# once the server holds the new. A locked drive stops it before anything is added; a key added is always given, even
# when a later step fails. The commands' output is dropped (it would carry the passwords); the job says only ids.
# Compatible with Windows PowerShell 5.1.

# The drives whose recovery passwords change: those with a letter, fixed (the system drive's too; WMI tells a
# removable one, which the BitLocker module calls Data like a fixed one), with one at least.
function Get-WmBitLockerKeyDrives {
    $fixed = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop |
            Where-Object { $_.DriveLetter -and $_.VolumeType -ne 2 } | ForEach-Object { [string]$_.DriveLetter })
    @(Get-BitLockerVolume -ErrorAction Stop | Where-Object {
            $fixed -contains [string]$_.MountPoint -and
            @($_.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' }).Count -gt 0
        } | Sort-Object MountPoint)
}

# The recovery passwords' ids of a drive, as BitLocker has them now.
function Get-WmRecoveryPasswordIds {
    param([string]$Drive)
    @((Get-BitLockerVolume -MountPoint $Drive -ErrorAction Stop).KeyProtector |
            Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' } | ForEach-Object { [string]$_.KeyProtectorId })
}

# The key change: its lines, then the job's exit code, last (0 changed; 1 not, or not all: the older keys kept where
# they couldn't go, the server given what the computer has).
function Invoke-WmBitLockerNewKey {
    param([string]$AgentExe = $script:WmAgentExe)
    $drives = Get-WmBitLockerKeyDrives
    if ($drives.Count -eq 0) {
        Write-Output 'No drive has a BitLocker recovery password: nothing to change.'
        return 0
    }
    $locked = @($drives | Where-Object { [string]$_.LockStatus -eq 'Locked' } | ForEach-Object { [string]$_.MountPoint })
    if ($locked.Count -gt 0) {
        Write-Output ("A drive is locked ({0}): its keys can't be read, so none is changed." -f ($locked -join ', '))
        return 1
    }
    $give = { & $AgentExe bitlocker-keys -lang en | Out-Null; $LASTEXITCODE }
    $old = [ordered]@{}
    $new = [ordered]@{}
    $added = $false
    try {
        foreach ($v in $drives) {
            $d = [string]$v.MountPoint
            $old[$d] = @($v.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' } | ForEach-Object { [string]$_.KeyProtectorId })
            $r = Add-BitLockerKeyProtector -MountPoint $d -RecoveryPasswordProtector -WarningAction SilentlyContinue -ErrorAction Stop
            $added = $true
            $new[$d] = @($r.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' -and $old[$d] -notcontains [string]$_.KeyProtectorId } |
                    ForEach-Object { [string]$_.KeyProtectorId })
            if ($new[$d].Count -eq 0) { throw "no new recovery password on $d" }
        }
    } catch {
        if ($added) { & $give | Out-Null }   # a key added is given all the same: the computer never holds one the server doesn't
        Write-Output "The key change stopped, the older keys kept: $($_.Exception.Message)"
        return 1
    }
    # The server gets the new keys with the old (both work until then); the older go only once it holds them all
    $code = & $give
    if ($code -ne 0) {
        Write-Output "The server doesn't hold the new recovery keys (wmanager-agent bitlocker-keys: $code): the older ones are kept, and the new ones too; the agent gives them again by itself."
        return 1
    }
    $ok = $true
    foreach ($d in $old.Keys) {
        foreach ($id in $old[$d]) {
            try { Remove-BitLockerKeyProtector -MountPoint $d -KeyProtectorId $id -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null }
            catch { $ok = $false; Write-Output "$d $id couldn't be removed: $($_.Exception.Message)" }
        }
        $left = Get-WmRecoveryPasswordIds -Drive $d
        $gone = @($old[$d] | Where-Object { $left -notcontains $_ })
        if ($gone.Count -ne $old[$d].Count) { $ok = $false }
        Write-Output ("{0} new recovery key {1}; removed {2}" -f $d, ($new[$d] -join ', '), $(if ($gone.Count) { $gone -join ', ' } else { 'none' }))
    }
    $code = & $give   # the server forgets the older ones (the agent does it in 5 minutes too)
    if ($code -ne 0) {
        Write-Output "The server wasn't given the keys after the change (wmanager-agent bitlocker-keys: $code); the agent gives them again by itself."
        $ok = $false
    }
    if (-not $ok) { return 1 }
    return 0
}
