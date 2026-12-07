# The steps on a lost computer's system drive (v1.2, requirement 30; docs/v1.2.md "30 A lost computer"), built into
# wmanager-agent.exe, which runs them in its order (agent/internal/agent/lost.go): not the payload's, which a server
# could withhold. Each a function the agent calls; an error is thrown, its message what the agent reports (never a key).
# Trials 23 to 25 (docs/trials.md): -forcerecovery removes the TPM protector, is refused while BitLocker is suspended,
# can be repeated; the recovery screen shows Group Policy's message; Windows Home can't be locked.

# The system drive's BitLocker: Windows Home, its protection (on, suspended: off with the drive encrypted and a
# protector there, or off: no BitLocker, decrypted, or device encryption waiting for its activation), and its recovery
# passwords' ids (upper case).
function Get-WmLostVolume {
    $sys = [string]$env:SystemDrive
    $edition = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).EditionID
    $v = Get-BitLockerVolume -MountPoint $sys -ErrorAction Stop
    $protectors = @($v.KeyProtector | Where-Object { $_ })
    $protection = 'off'
    if ([string]$v.ProtectionStatus -eq 'On') {
        $protection = 'on'
    } elseif ([string]$v.VolumeStatus -eq 'FullyEncrypted' -and $protectors.Count -gt 0) {
        $protection = 'suspended'
    }
    [pscustomobject]@{
        home               = $edition -like 'Core*'
        protection         = $protection
        recovery_passwords = @($protectors | Where-Object { [string]$_.KeyProtectorType -eq 'RecoveryPassword' } |
                                 ForEach-Object { ([string]$_.KeyProtectorId).ToUpperInvariant() })
    }
}

function Resume-WmLostVolume {
    Resume-BitLocker -MountPoint $env:SystemDrive -ErrorAction Stop | Out-Null
}

# A new recovery password: its id.
function Add-WmLostRecoveryPassword {
    $before = @((Get-WmLostVolume).recovery_passwords)
    Add-BitLockerKeyProtector -MountPoint $env:SystemDrive -RecoveryPasswordProtector -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
    $new = @((Get-WmLostVolume).recovery_passwords | Where-Object { $_ -notin $before })
    if ($new.Count -ne 1) { throw "the new recovery password isn't found ($($new.Count) new)" }
    $new[0]
}

# Every recovery password but those kept, and every external key and password, removed; checked after.
function Remove-WmLostProtectors {
    param([string[]]$Keep = @())
    $keepIds = @($Keep | ForEach-Object { $_.ToUpperInvariant() })
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    # A key to keep that the drive hasn't: nothing removed (the drive would be left with none the server holds)
    $have = @($v.KeyProtector | Where-Object { $_ -and [string]$_.KeyProtectorType -eq 'RecoveryPassword' } | ForEach-Object { ([string]$_.KeyProtectorId).ToUpperInvariant() })
    $missing = @($keepIds | Where-Object { $_ -notin $have })
    if ($keepIds.Count -eq 0 -or $missing.Count -gt 0) { throw "the recovery passwords to keep aren't on the drive: $($missing -join ', ')" }
    foreach ($p in @($v.KeyProtector | Where-Object { $_ })) {
        $type = [string]$p.KeyProtectorType
        $id = ([string]$p.KeyProtectorId).ToUpperInvariant()
        if (($type -eq 'RecoveryPassword' -and $id -notin $keepIds) -or $type -in @('ExternalKey', 'Password')) {
            Remove-BitLockerKeyProtector -MountPoint $env:SystemDrive -KeyProtectorId ([string]$p.KeyProtectorId) -ErrorAction Stop | Out-Null
        }
    }
    $left = @(@(Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).KeyProtector | Where-Object {
            $_ -and ((([string]$_.KeyProtectorType -eq 'RecoveryPassword') -and ([string]$_.KeyProtectorId).ToUpperInvariant() -notin $keepIds) -or
                [string]$_.KeyProtectorType -in @('ExternalKey', 'Password')) })
    if ($left.Count -gt 0) { throw "keys left after their removal: $(@($left | ForEach-Object { [string]$_.KeyProtectorId }) -join ', ')" }
}

# The recovery screen's message, as Group Policy sets it ("" removes it).
$script:WmFveKey = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
function Set-WmRecoveryMessage {
    param([string]$Message)
    if (-not $Message) { Remove-WmRecoveryMessage; return }
    if (-not (Test-Path -LiteralPath $script:WmFveKey)) { New-Item -Path $script:WmFveKey -Force | Out-Null }
    New-ItemProperty -LiteralPath $script:WmFveKey -Name RecoveryKeyMessageSource -Value 2 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -LiteralPath $script:WmFveKey -Name RecoveryKeyMessage -Value $Message -PropertyType String -Force | Out-Null
}

function Remove-WmRecoveryMessage {
    foreach ($n in 'RecoveryKeyMessageSource', 'RecoveryKeyMessage') {
        if ($null -ne (Get-ItemProperty -LiteralPath $script:WmFveKey -Name $n -ErrorAction SilentlyContinue)) {
            Remove-ItemProperty -LiteralPath $script:WmFveKey -Name $n -ErrorAction Stop
        }
    }
}

# manage-bde, a function of its own for the tests to stand in for: its output, and its exit code last.
function Invoke-WmManageBde {
    param([string[]]$Arguments)
    $ErrorActionPreference = 'Continue'   # its error output is text, as its standard output: the exit code decides
    $out = & (Join-Path $env:SystemRoot 'System32\manage-bde.exe') @Arguments 2>&1 | Out-String
    $out.Trim()
    $LASTEXITCODE
}

# The message set, then BitLocker's recovery forced at the next start (its TPM protector removed); refused while
# BitLocker is suspended or the drive has no recovery password: its exit code checked.
function Invoke-WmForceRecovery {
    param([string]$Message)
    Set-WmRecoveryMessage -Message $Message
    $r = @(Invoke-WmManageBde -Arguments @('-forcerecovery', [string]$env:SystemDrive))
    if ($r[-1] -ne 0) { throw "manage-bde -forcerecovery: exit code $($r[-1]): $($r[0])" }
}

# shutdown.exe, a function of its own for the tests: forced (the users' programs closed, the users signed out).
function Invoke-WmShutdown {
    param([string]$How)
    & (Join-Path $env:SystemRoot 'System32\shutdown.exe') $How /f /t 0 /d p:4:1
    if ($LASTEXITCODE -ne 0) { throw "shutdown.exe ${How}: exit code $LASTEXITCODE" }
}

function Restart-WmLost { Invoke-WmShutdown -How '/r' }
function Stop-WmLost { Invoke-WmShutdown -How '/s' }

# Found: the TPM protector back, protection on, the message removed.
function Unlock-WmLostVolume {
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    if (-not @($v.KeyProtector | Where-Object { $_ -and [string]$_.KeyProtectorType -eq 'Tpm' }).Count) {
        Add-BitLockerKeyProtector -MountPoint $env:SystemDrive -TpmProtector -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
    }
    if ([string](Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus -ne 'On') {
        Resume-BitLocker -MountPoint $env:SystemDrive -ErrorAction Stop | Out-Null
    }
    Remove-WmRecoveryMessage
}
