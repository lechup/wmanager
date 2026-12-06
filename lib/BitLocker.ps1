# BitLocker (v1.2, requirement 27, docs/v1.2.md "27 BitLocker with key escrow"): the recovery keys' change after one
# was shown (27b), run as a signed single job (library\once\bitlocker-new-key.ps1, as SYSTEM).
#
# A new recovery password for each drive that has one (the system drive, fixed data drives; removable ones left
# alone), all of them given to the server by the agent (wmanager-agent bitlocker-keys), and the older ones removed
# only once the server holds every new one: a key read out on the phone stops working, and the computer is never
# left with a key the server doesn't hold. The commands' output is dropped (it would carry the passwords); the job
# says only the keys' ids.
# Compatible with Windows PowerShell 5.1.

# The drives whose recovery passwords change: those with a letter, fixed (the system drive's too; WMI tells a
# removable one, which the BitLocker module calls Data like a fixed one), with one at least.
function Get-WmBitLockerKeyDrives {
    $fixed = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume |
            Where-Object { $_.DriveLetter -and $_.VolumeType -ne 2 } | ForEach-Object { [string]$_.DriveLetter })
    @(Get-BitLockerVolume | Where-Object {
            $fixed -contains [string]$_.MountPoint -and
            @($_.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' }).Count -gt 0
        } | Sort-Object MountPoint)
}

# The key change: its lines, then the job's exit code, last (0 changed, 1 not: the older keys kept, both working).
function Invoke-WmBitLockerNewKey {
    param([string]$AgentExe = $script:WmAgentExe)
    $drives = Get-WmBitLockerKeyDrives
    if ($drives.Count -eq 0) {
        Write-Output 'No drive has a BitLocker recovery password: nothing to change.'
        return 0
    }
    $old = [ordered]@{}
    $new = [ordered]@{}
    foreach ($v in $drives) {
        $d = [string]$v.MountPoint
        $old[$d] = @($v.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' } | ForEach-Object { [string]$_.KeyProtectorId })
        $r = Add-BitLockerKeyProtector -MountPoint $d -RecoveryPasswordProtector -WarningAction SilentlyContinue
        $new[$d] = @($r.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' -and $old[$d] -notcontains [string]$_.KeyProtectorId } |
                ForEach-Object { [string]$_.KeyProtectorId })
        if ($new[$d].Count -eq 0) { throw "no new recovery password on $d" }
    }
    # The server gets the new keys with the old (both work until then); the older go only once it holds them all
    & $AgentExe bitlocker-keys -lang en | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Output "The server doesn't hold the new recovery keys (wmanager-agent bitlocker-keys: $LASTEXITCODE): the older ones are kept, and the new ones too; the agent gives them again by itself."
        return 1
    }
    foreach ($d in $old.Keys) {
        foreach ($id in $old[$d]) { Remove-BitLockerKeyProtector -MountPoint $d -KeyProtectorId $id -WarningAction SilentlyContinue | Out-Null }
    }
    & $AgentExe bitlocker-keys -lang en | Out-Null   # the server forgets the older ones (the agent does it in 5 minutes too)
    foreach ($d in $new.Keys) { Write-Output ("{0} new recovery key {1}; removed {2}" -f $d, ($new[$d] -join ', '), ($old[$d] -join ', ')) }
    return 0
}
