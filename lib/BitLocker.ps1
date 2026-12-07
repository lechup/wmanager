# BitLocker (v1.2, requirement 27, docs/v1.2.md "27 BitLocker with key escrow"): turning it on (27c, the library's
# group script library\scripts\bitlocker.ps1) and the recovery keys' change after one was shown (27b, run as a signed
# single job, library\once\bitlocker-new-key.ps1), both as SYSTEM.
#
# Turning it on: the system drive with the TPM only, XTS-AES 256, the used space only, its recovery password given to
# the server (wmanager-agent bitlocker-keys) before protection is on; a drive encrypted with another method (Windows'
# device encryption, XTS-AES 128) is decrypted first, then encrypted again (Windows Pro and later; Windows Home can't
# turn BitLocker on, so its device encryption is finished there: a recovery password given to the server, the TPM,
# protection resumed). Fixed data drives too when the item says so, unlocked with the system drive. BitLocker set by
# Group Policy or another MDM is left to it, its keys given all the same.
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

# Windows' exit code for "not now" of a group script (lib\Managed.ps1): tried again at the next run.
$script:WmBitLockerNotNow = 75

# BitLocker set by Group Policy or another MDM: values under the FVE policies but the recovery message wmanager sets
# (a lost computer, v1.2), or the MDM's BitLocker node.
function Test-WmBitLockerManaged {
    $fve = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
    if (Test-Path -LiteralPath $fve) {
        $own = @('RecoveryKeyMessage', 'RecoveryKeyMessageSource')
        if (@((Get-Item -LiteralPath $fve).Property | Where-Object { $own -notcontains $_ }).Count -gt 0) { return $true }
    }
    $mdm = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\BitLocker'
    (Test-Path -LiteralPath $mdm) -and @((Get-Item -LiteralPath $mdm).Property).Count -gt 0
}

# Windows Home (EditionID Core, CoreN, CoreSingleLanguage, CoreCountrySpecific): device encryption only.
function Test-WmWindowsHome {
    [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).EditionID -like 'Core*'
}

# A drive's recovery password, made when it has none (protection stays as it was).
function Add-WmRecoveryPassword {
    param([string]$Drive)
    if (@(Get-WmRecoveryPasswordIds -Drive $Drive).Count -eq 0) {
        Add-BitLockerKeyProtector -MountPoint $Drive -RecoveryPasswordProtector -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
    }
}

# The library's item: its lines, then the script's exit code, last (0 done, 75 not now: tried again at the next run,
# 1 an error). FixedDrives: fixed data drives too; LockoutThreshold: Windows' machine account lockout threshold (failed
# sign-ins before a restart into BitLocker's recovery; 0 leaves it as it is).
function Invoke-WmBitLockerItem {
    param([bool]$FixedDrives = $false, [int]$LockoutThreshold = 0, [string]$AgentExe = $script:WmAgentExe)
    $give = { & $AgentExe bitlocker-keys -lang en | Out-Null; $LASTEXITCODE }
    if (Test-WmBitLockerManaged) {
        $code = & $give
        Write-Output "BitLocker is set by Group Policy or another MDM: left to it, its recovery keys given to the server (wmanager-agent bitlocker-keys: $code)."
        if ($code -ne 0) { return $script:WmBitLockerNotNow }
        return 0
    }
    $tpm = Get-Tpm -ErrorAction Stop
    if (-not ($tpm.TpmPresent -and $tpm.TpmReady)) {
        Write-Output 'No TPM ready on this computer: BitLocker not turned on (the TPM only is the item''s way).'
        return 1
    }
    $sys = [string]$env:SystemDrive
    $v = Get-BitLockerVolume -MountPoint $sys -ErrorAction Stop
    $status = [string]$v.VolumeStatus
    $method = [string]$v.EncryptionMethod
    $hasTpm = @($v.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'Tpm' }).Count -gt 0
    $homeEdition = Test-WmWindowsHome
    if ($status -like 'Decryption*') {
        Write-Output "$sys is being decrypted ($($v.EncryptionPercentage)% left), to be encrypted again with XTS-AES 256: tried again at the next run."
        return $script:WmBitLockerNotNow
    }
    if ($status -eq 'FullyDecrypted') {
        if ($homeEdition) {
            Write-Output "$sys isn't encrypted, and Windows Home can't turn BitLocker on: left as it is."
            return 0
        }
        Add-WmRecoveryPassword -Drive $sys
        if ((& $give) -ne 0) {
            Write-Output "$sys's recovery password isn't on the server yet: BitLocker not turned on until it is (tried again at the next run)."
            return $script:WmBitLockerNotNow
        }
        Enable-BitLocker -MountPoint $sys -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector -SkipHardwareTest -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
        Write-Output "$sys BitLocker turned on (the TPM, XTS-AES 256, the used space only); its recovery password on the server. Windows encrypts it in the background."
    } elseif ($method -ne 'XtsAes256' -and -not $homeEdition) {
        Disable-BitLocker -MountPoint $sys -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
        Write-Output "$sys is encrypted with ${method}: decrypted now (in the background, the drive unprotected until it is encrypted again), then encrypted with XTS-AES 256 at a later run."
        return $script:WmBitLockerNotNow
    } else {
        # Encrypted as it should be (or Windows Home's device encryption): its key on the server, then the TPM and
        # protection, which a drive still waiting for activation (no protector) hasn't
        Add-WmRecoveryPassword -Drive $sys
        if ((& $give) -ne 0) {
            Write-Output "$sys's recovery password isn't on the server yet: tried again at the next run."
            return $script:WmBitLockerNotNow
        }
        if (-not $hasTpm) {
            Add-BitLockerKeyProtector -MountPoint $sys -TpmProtector -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
            Resume-BitLocker -MountPoint $sys -ErrorAction Stop | Out-Null
            Write-Output "$sys protection on with the TPM ($method); its recovery password on the server."
        } else {
            Write-Output "$sys BitLocker on ($method); its recovery password on the server."
        }
    }
    if ($LockoutThreshold -gt 0) {
        $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        New-ItemProperty -LiteralPath $k -Name MaxDevicePasswordFailedAttempts -Value $LockoutThreshold -PropertyType DWord -Force | Out-Null
        Write-Output "The machine account lockout threshold: $LockoutThreshold failed sign-ins."
    }
    if ($FixedDrives -and -not $homeEdition) {
        $fixed = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop |
                Where-Object { $_.DriveLetter -and $_.VolumeType -eq 1 } | ForEach-Object { [string]$_.DriveLetter } | Sort-Object)
        $later = $false
        foreach ($d in $fixed) {
            $dv = Get-BitLockerVolume -MountPoint $d -ErrorAction Stop
            if ([string]$dv.VolumeStatus -ne 'FullyDecrypted') { continue }   # encrypted already, or under way: left
            if ([string](Get-BitLockerVolume -MountPoint $sys -ErrorAction Stop).VolumeStatus -ne 'FullyEncrypted') { $later = $true; break }
            Add-WmRecoveryPassword -Drive $d
            if ((& $give) -ne 0) { $later = $true; continue }
            Enable-BitLocker -MountPoint $d -EncryptionMethod XtsAes256 -UsedSpaceOnly -RecoveryPasswordProtector -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
            Enable-BitLockerAutoUnlock -MountPoint $d -ErrorAction Stop | Out-Null
            & $give | Out-Null   # the password Enable-BitLocker added too
            Write-Output "$d BitLocker turned on (XTS-AES 256, unlocked with $sys); its recovery passwords on the server."
        }
        if ($later) {
            Write-Output 'The fixed data drives wait for the system drive to be encrypted, or for their keys to be on the server: tried again at the next run.'
            return $script:WmBitLockerNotNow
        }
    }
    return 0
}
