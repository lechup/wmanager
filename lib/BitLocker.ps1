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

# BitLocker set by Group Policy for the system drive (its encryption, its protectors), by MBAM, or by an MDM's BitLocker
# node: left to it. Other FVE policies (the security baselines' DMA or removable drives' settings, the recovery message
# a lost computer's lock sets) aren't the system drive's.
function Test-WmBitLockerManaged {
    $fve = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
    if (Test-Path -LiteralPath $fve) {
        $os = @((Get-Item -LiteralPath $fve).Property | Where-Object {
                $_ -like 'OS*' -or $_ -in @('EncryptionMethodWithXtsOs', 'EncryptionMethod', 'UseAdvancedStartup', 'EnableBDEWithNoTPM') -or $_ -like 'UseTPM*'
            })
        if ($os.Count -gt 0 -or (Test-Path -LiteralPath "$fve\MDOPBitLockerManagement")) { return $true }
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

# Whether the server holds every recovery password of a drive: the agent gives all the keys and says each one's id and
# whether the server holds it ("C: {id}: on the server", in English; ids only, never a password). Per drive, so a
# drive the agent can't read (a locked disk from another computer) doesn't hold the others up.
function Test-WmKeysHeld {
    param([string]$Drive, [string]$AgentExe)
    $ids = @(Get-WmRecoveryPasswordIds -Drive $Drive)
    if ($ids.Count -eq 0) { return $false }
    $lines = @(& $AgentExe bitlocker-keys -lang en)
    foreach ($id in $ids) {
        if (-not @($lines | Where-Object { "$_" -eq "$Drive ${id}: on the server" }).Count) { return $false }
    }
    $true
}

# A WMI method of a volume, as Invoke-CimMethod calls it (a function of its own, for the tests to stand in for).
function Invoke-WmVolumeMethod {
    param($InputObject, [string]$MethodName, [hashtable]$Arguments = @{})
    Invoke-CimMethod -InputObject $InputObject -MethodName $MethodName -Arguments $Arguments -ErrorAction Stop
}

# The library's item: its lines, then the script's exit code, last (0 done, 75 not now: tried again at the next run,
# 1 an error, its message the last line). FixedDrives: fixed data drives too; LockoutThreshold: Windows' machine
# account lockout threshold (failed sign-ins before a restart into BitLocker's recovery, 4 to 999; 0: none, one set
# before removed).
function Invoke-WmBitLockerItem {
    param([bool]$FixedDrives = $false, [int]$LockoutThreshold = 0, [string]$AgentExe = $script:WmAgentExe)
    try {
        Invoke-WmBitLockerSteps -FixedDrives $FixedDrives -LockoutThreshold $LockoutThreshold -AgentExe $AgentExe
    } catch {
        Write-Output "BitLocker: $($_.Exception.Message)"
        1
    }
}

function Invoke-WmBitLockerSteps {
    param([bool]$FixedDrives, [int]$LockoutThreshold, [string]$AgentExe)
    if (Test-WmBitLockerManaged) {
        & $AgentExe bitlocker-keys -lang en | Out-Null
        $code = $LASTEXITCODE
        Write-Output "BitLocker is set by Group Policy or another MDM: left to it, its recovery keys given to the server (wmanager-agent bitlocker-keys: $code)."
        if ($code -ne 0) { return $script:WmExitNotNow }
        return 0
    }
    $tpm = Get-Tpm -ErrorAction Stop
    if (-not ($tpm.TpmPresent -and $tpm.TpmReady)) {
        Write-Output 'No TPM ready on this computer: BitLocker not turned on (the TPM only is the item''s way).'
        return 1
    }
    $homeEdition = Test-WmWindowsHome
    $sys = [string]$env:SystemDrive
    $v = Get-BitLockerVolume -MountPoint $sys -ErrorAction Stop
    $status = [string]$v.VolumeStatus
    $method = [string]$v.EncryptionMethod
    $hasTpm = @($v.KeyProtector | Where-Object { [string]$_.KeyProtectorType -eq 'Tpm' }).Count -gt 0
    if ($status -like 'Decryption*') {
        Write-Output "$sys is being decrypted ($($v.EncryptionPercentage)% left): tried again at the next run."
        return $script:WmExitNotNow
    }
    if ($status -eq 'FullyDecrypted') {
        if ($homeEdition) {
            Write-Output "$sys isn't encrypted, and Windows Home can't turn BitLocker on: left as it is."
            return 0
        }
        Add-WmRecoveryPassword -Drive $sys
        if (-not (Test-WmKeysHeld -Drive $sys -AgentExe $AgentExe)) {
            Write-Output "$sys's recovery password isn't on the server yet: BitLocker not turned on until it is (tried again at the next run)."
            return $script:WmExitNotNow
        }
        Enable-BitLocker -MountPoint $sys -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector -SkipHardwareTest -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
        Write-Output "$sys BitLocker turned on (the TPM, XTS-AES 256, the used space only); its recovery password on the server. Windows encrypts it in the background."
        if ($FixedDrives) {
            Write-Output 'The fixed data drives wait for the system drive to be encrypted: tried again at the next run.'
            return $script:WmExitNotNow
        }
        return 0
    }
    if ($method -ne 'XtsAes256' -and -not $homeEdition) {
        $auto = @(Get-BitLockerVolume -ErrorAction Stop | Where-Object { $_.MountPoint -ne $sys -and $_.AutoUnlockEnabled -eq $true } | ForEach-Object { [string]$_.MountPoint })
        if ($auto.Count -gt 0) {
            # Windows decrypts no system drive holding other drives' auto-unlock keys
            Write-Output "$sys is encrypted with ${method}; it can't be decrypted to be encrypted again while $($auto -join ', ') unlock with it: left as it is."
            return 1
        }
        Disable-BitLocker -MountPoint $sys -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
        Write-Output "$sys is encrypted with ${method}: decrypted now (in the background, the drive unprotected until it is encrypted again), then encrypted with XTS-AES 256 at a later run."
        return $script:WmExitNotNow
    }
    # Encrypted as it should be (or Windows Home's device encryption): its key on the server, then the TPM and
    # protection, which a drive still waiting for activation (no protector) hasn't
    Add-WmRecoveryPassword -Drive $sys
    if (-not (Test-WmKeysHeld -Drive $sys -AgentExe $AgentExe)) {
        Write-Output "$sys's recovery password isn't on the server yet: tried again at the next run."
        return $script:WmExitNotNow
    }
    if (-not $hasTpm) {
        Add-BitLockerKeyProtector -MountPoint $sys -TpmProtector -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
        Resume-BitLocker -MountPoint $sys -ErrorAction Stop | Out-Null
        Write-Output "$sys protection on with the TPM ($method); its recovery password on the server."
    } elseif ([string]$v.ProtectionStatus -ne 'On') {
        # Suspended (a firmware update's restart waits): not resumed here, looked at again at the next run
        Write-Output "$sys BitLocker is suspended (Windows resumes it after its restart): tried again at the next run."
        return $script:WmExitNotNow
    } else {
        Write-Output "$sys BitLocker on ($method); its recovery password on the server."
    }
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if ($LockoutThreshold -gt 0) {
        $n = [math]::Min([math]::Max($LockoutThreshold, 4), 999)   # Windows takes 4 to 999
        New-ItemProperty -LiteralPath $k -Name MaxDevicePasswordFailedAttempts -Value $n -PropertyType DWord -Force | Out-Null
        Write-Output "The machine account lockout threshold: $n failed sign-ins."
    } elseif ($null -ne (Get-ItemProperty -LiteralPath $k -Name MaxDevicePasswordFailedAttempts -ErrorAction SilentlyContinue)) {
        Remove-ItemProperty -LiteralPath $k -Name MaxDevicePasswordFailedAttempts -ErrorAction Stop
        Write-Output 'The machine account lockout threshold removed.'
    }
    if (-not $FixedDrives -or $homeEdition) { return 0 }
    if ($status -ne 'FullyEncrypted') {
        Write-Output 'The fixed data drives wait for the system drive to be encrypted: tried again at the next run.'
        return $script:WmExitNotNow
    }
    $later = $false
    $fixed = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop |
            Where-Object { $_.DriveLetter -and $_.VolumeType -eq 1 } | Sort-Object DriveLetter)
    foreach ($w in $fixed) {
        $d = [string]$w.DriveLetter
        $dv = Get-BitLockerVolume -MountPoint $d -ErrorAction Stop
        $ds = [string]$dv.VolumeStatus
        if ([string]$dv.LockStatus -eq 'Locked') { Write-Output "$d is locked (another computer's disk?): left alone."; continue }
        if ($ds -like 'Decryption*') { $later = $true; continue }
        if ($ds -ne 'FullyDecrypted' -and [string]$dv.EncryptionMethod -ne 'XtsAes256') {
            Disable-BitLocker -MountPoint $d -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null   # device encryption's XTS-AES 128
            Write-Output "$d is encrypted with $($dv.EncryptionMethod): decrypted now, then encrypted with XTS-AES 256 at a later run."
            $later = $true
            continue
        }
        Add-WmRecoveryPassword -Drive $d
        if (-not (Test-WmKeysHeld -Drive $d -AgentExe $AgentExe)) { Write-Output "$d's recovery password isn't on the server yet."; $later = $true; continue }
        if ($ds -eq 'FullyDecrypted') {
            # Encrypted with the protector it has (its recovery password, on the server): no new one added before
            $r = Invoke-WmVolumeMethod -InputObject $w -MethodName Encrypt -Arguments @{ EncryptionMethod = [uint32]7; EncryptionFlags = [uint32]1 }
            if ($r.ReturnValue -ne 0) { throw ('{0} Encrypt: 0x{1:X8}' -f $d, [uint32]$r.ReturnValue) }
            Write-Output "$d BitLocker turned on (XTS-AES 256, the used space only); its recovery password on the server."
        }
        if ($dv.AutoUnlockEnabled -ne $true) {
            Enable-BitLockerAutoUnlock -MountPoint $d -ErrorAction Stop | Out-Null
            Write-Output "$d unlocks with $sys."
        }
    }
    if ($later) {
        Write-Output 'A fixed data drive is being decrypted, or its key isn''t on the server yet: tried again at the next run.'
        return $script:WmExitNotNow
    }
    return 0
}
