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
    # Any of the TPM's protectors (Tpm, TpmPin, TpmStartupKey...): a drive takes one only
    if (-not @($v.KeyProtector | Where-Object { $_ -and [string]$_.KeyProtectorType -like 'Tpm*' }).Count) {
        Add-BitLockerKeyProtector -MountPoint $env:SystemDrive -TpmProtector -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
    }
    if ([string](Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus -ne 'On') {
        Resume-BitLocker -MountPoint $env:SystemDrive -ErrorAction Stop | Out-Null
    }
    Remove-WmRecoveryMessage
}

# The wipe (v1.2, requirement 30; trial 24): the system drive left to its TPM alone, which opens it for Windows'
# reset until the reset formats it: the TPM protector put back when gone (a computer locked before, started with its
# key), protection on, every recovery password, external key and password removed. A drive without BitLocker:
# nothing. The fixed data drives lose their recovery passwords and passwords (their auto-unlock keys stay: the reset
# takes those with the system drive, and nothing opens them after); a data drive that can't is said, not stopped at.
function Clear-WmLostRecoveryPasswords {
    $sys = [string]$env:SystemDrive
    foreach ($d in @(Get-BitLockerVolume -ErrorAction Stop | Where-Object { [string]$_.VolumeType -eq 'Data' -and $_.MountPoint -and [string]$_.MountPoint -ne $sys })) {
        foreach ($p in @($d.KeyProtector | Where-Object { $_ -and [string]$_.KeyProtectorType -in @('RecoveryPassword', 'Password') })) {
            try {
                Remove-BitLockerKeyProtector -MountPoint ([string]$d.MountPoint) -KeyProtectorId ([string]$p.KeyProtectorId) -ErrorAction Stop | Out-Null
            } catch { Write-Output "$($d.MountPoint): a key not removed: $($_.Exception.Message)" }
        }
    }
    $v = Get-BitLockerVolume -MountPoint $sys -ErrorAction Stop
    if (@($v.KeyProtector | Where-Object { $_ }).Count -eq 0) { return }
    if (-not @($v.KeyProtector | Where-Object { $_ -and [string]$_.KeyProtectorType -like 'Tpm*' }).Count) {
        Add-BitLockerKeyProtector -MountPoint $sys -TpmProtector -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null
    }
    if ([string](Get-BitLockerVolume -MountPoint $sys -ErrorAction Stop).ProtectionStatus -ne 'On' -and [string]$v.VolumeStatus -eq 'FullyEncrypted') {
        Resume-BitLocker -MountPoint $sys -ErrorAction Stop | Out-Null
    }
    foreach ($p in @((Get-BitLockerVolume -MountPoint $sys -ErrorAction Stop).KeyProtector | Where-Object { $_ })) {
        if ([string]$p.KeyProtectorType -in @('RecoveryPassword', 'ExternalKey', 'Password')) {
            Remove-BitLockerKeyProtector -MountPoint $sys -KeyProtectorId ([string]$p.KeyProtectorId) -ErrorAction Stop | Out-Null
        }
    }
    $left = @((Get-BitLockerVolume -MountPoint $sys -ErrorAction Stop).KeyProtector | Where-Object {
            $_ -and [string]$_.KeyProtectorType -in @('RecoveryPassword', 'ExternalKey', 'Password') })
    if ($left.Count -gt 0) { throw "keys left after their removal: $(@($left | ForEach-Object { [string]$_.KeyProtectorId }) -join ', ')" }
}

# reagentc, a function of its own for the tests: its output, and its exit code last.
function Invoke-WmReagentc {
    param([string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $out = & (Join-Path $env:SystemRoot 'System32\reagentc.exe') @Arguments 2>&1 | Out-String
    $out.Trim()
    $LASTEXITCODE
}

# Whether Windows' recovery environment is on: its location, which reagentc /info names only then (its words are the
# system's language, the path isn't; a recovery image's location, which it may name too, isn't WindowsRE's).
function Test-WmRecoveryEnvironment {
    $r = @(Invoke-WmReagentc -Arguments @('/info'))
    [bool]([string]$r[0] -match '\\\\\?\\GLOBALROOT\\[^\r\n]*\\WindowsRE')
}

# The reset needs the recovery environment (without it the call fails): put back when it is off.
function Enable-WmRecoveryEnvironment {
    if (Test-WmRecoveryEnvironment) { return }
    $r = @(Invoke-WmReagentc -Arguments @('/enable'))
    if (-not (Test-WmRecoveryEnvironment)) { throw "Windows' recovery environment can't be put back (reagentc /enable: exit code $($r[-1]): $($r[0]))" }
}

# Windows' own wipe, without Intune (MDM_RemoteWipe.doWipeProtectedMethod, as SYSTEM): "reset this PC, remove
# everything", which goes on after a power loss. Windows restarts into it some seconds after the call.
function Invoke-WmWipe {
    $ns = 'root\cimv2\mdm\dmmap'
    $instance = Get-CimInstance -Namespace $ns -ClassName MDM_RemoteWipe -Filter "ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'" -ErrorAction Stop
    if (-not $instance) { throw 'no MDM_RemoteWipe on this Windows' }
    Invoke-WmWipeMethod -Instance $instance
}

# The call itself, a function of its own for the tests.
function Invoke-WmWipeMethod {
    param($Instance)
    $session = New-CimSession -ErrorAction Stop
    try {
        $params = New-Object Microsoft.Management.Infrastructure.CimMethodParametersCollection
        $params.Add([Microsoft.Management.Infrastructure.CimMethodParameter]::Create('param', '', 'String', 'In'))
        $r = $session.InvokeMethod('root\cimv2\mdm\dmmap', $Instance, 'doWipeProtectedMethod', $params)
        if ($r -and $r.ReturnValue -and $null -ne $r.ReturnValue.Value -and [int64]$r.ReturnValue.Value -ne 0) {
            throw "doWipeProtectedMethod returned $($r.ReturnValue.Value)"
        }
    } finally {
        Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue
    }
}

# The wipe's fallback, when the reset can't start: every protector replaced with a recovery password made here and
# never sent (its id only comes out), the recovery forced: the data unreadable, the computer to be installed again.
function Lock-WmNeverSent {
    $id = Add-WmLostRecoveryPassword
    Remove-WmLostProtectors -Keep @($id)
    Invoke-WmForceRecovery -Message ''
}
