# The BIOS update's install (v1.4, part 33d-2; docs/agent.md "A BIOS update in the window"), run by wmanager-agent's
# service as SYSTEM at the end of the restart's notice, just before the restart, with the update it fetched and checked
# (-Data: its JSON in base64, the agent's BIOSUpdate: the maker, the version, the folder, the program and its arguments,
# the maker's own restart left out). In turn: the computer on mains power, its battery charged enough for the makers'
# tools (as the agent checks before the notice, BIOSPower); no firmware Windows staged waiting for a restart; a Dell's
# or an HP's BIOS password the agent holds removed through its maker's WMI (never on a command line; part 33d-3), set
# back when nothing is installed, the computer's own set after the restart (Invoke-Startup.ps1, the job bios-password);
# a Lenovo with a supervisor password let to flash without it (its setting turned on with the computer's own, from the
# restart: 12, and left on; an older one without the setting tried as without a password; part 33d-3b); BitLocker's
# protection of the system drive suspended for one restart (the flash changes what the TPM measures); the maker's
# install, waited for with all it starts; installed, Windows Update's device firmware with it (never the system's own).
# Its exit code, the agent's: 0 installed (the restart at once); 10 nothing changed for now (its notice again in the
# next window): not on mains power or its battery low, the BIOS's lock not had within 2 minutes, a Dell's or an HP's
# BIOS password not removed, or a Lenovo's setting not changed or maybe not kept (its restart first), for now (a change
# of the computer's own under way or the agent busy with it, the agent or the BIOS not answering, the BIOS's wrong tries
# of this start used, any error); 12 firmware Windows staged waits for a restart, or a Lenovo's setting changed for the
# flash (nothing installed: the agent restarts for it, its notice again in the next window, decided 2026-12-23); 11 not
# installed for a reason another window won't change (nothing changed, BitLocker resumed: the reason on the output; a
# BIOS password wmanager doesn't hold, one the BIOS refuses to remove or refuses for a Lenovo's setting, a Lenovo's
# setting the BIOS refuses to change, a Lenovo's setting without the value that lets a flash go without it); any other
# (1) failed after the maker's install ran, which may have staged something, or BitLocker not resumed: the agent
# restarts the computer, BitLocker still suspended for that restart. Its lines, in English, are the agent's log.
param(
    [Parameter(Mandatory = $true)][string]$Data,
    [switch]$NoRun   # the functions only (the tests)
)

$ErrorActionPreference = 'Stop'
$script:WmBiosStarted = Get-Date
# The minutes of the agent's 45 the install takes at most here, its lines told before the agent's end
$script:WmBiosBudgetMinutes = 40

# The update the agent gives.
function ConvertFrom-WmBiosData {
    param([string]$Data)
    return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Data)) | ConvertFrom-Json
}

# The battery's charge the install needs at least, in percent (the makers' tools refuse lower, each its own: the
# highest of theirs, so the refusal is ours, said, and tried again in the next window).
$script:WmBiosMinCharge = 50

# Windows' power status: on mains power, a battery there, its charge in percent (-1 not known).
function Get-WmPowerStatus {
    Add-Type -AssemblyName System.Windows.Forms
    $p = [Windows.Forms.SystemInformation]::PowerStatus
    return ConvertTo-WmPowerStatus -Line ([int]$p.PowerLineStatus) -Charge ([int]$p.BatteryChargeStatus) -Life $p.BatteryLifePercent
}

# Windows' power status read as the agent reads it (BIOSPower): its line 1 online (0 offline, 255 not known); its
# battery's status 128 none (255 not known: a battery taken as there); its charge 0 to 1 (else not known).
function ConvertTo-WmPowerStatus {
    param([int]$Line, [int]$Charge, [double]$Life)
    $percent = -1
    if ($Life -ge 0 -and $Life -le 1) { $percent = [int][math]::Round($Life * 100) }
    return [pscustomobject]@{
        Online  = $Line -eq 1
        Battery = -not ($Charge -ne 255 -and ($Charge -band 128))
        Percent = $percent
    }
}

# Why the computer's power keeps the install off ($null: none): not on mains power, or its battery too low.
function Get-WmBiosPowerProblem {
    $p = Get-WmPowerStatus
    if (-not $p.Battery) { return $null }   # a desktop: mains power only
    if (-not $p.Online) { return 'not on mains power' }
    if ($p.Percent -ge 0 -and $p.Percent -lt $script:WmBiosMinCharge) {
        return "its battery at $($p.Percent)%, under $($script:WmBiosMinCharge)%"
    }
    return $null
}

# The firmware Windows staged on its own and that waits for a restart (a device of the class Firmware whose problem is
# 14, "needs a restart": its automatic updates may have staged its BIOS): their names, ids and versions as the ESRT
# has them (the version its firmware runs), in order (the agent tells the same still waiting after its restart for it);
# none when it can't be read.
function Get-WmPendingFirmware {
    try {
        $versions = Get-WmEsrtVersions
        return @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "PNPClass = 'Firmware'" -ErrorAction Stop |
                Where-Object { $_.ConfigManagerErrorCode -eq 14 } | ForEach-Object {
                    $id = "$($_.DeviceID)"
                    if ($id -match 'RES_\{([0-9a-f-]{36})\}' -and $versions.ContainsKey($Matches[1].ToLowerInvariant())) {
                        $id += ", version $($versions[$Matches[1].ToLowerInvariant()])"
                    }
                    if ($_.Name) { "$($_.Name) ($id)" } else { $id }
                } | Sort-Object)
    } catch { return @() }
}

# The ESRT's firmware resources (HKLM\HARDWARE\UEFI\ESRT): the version each runs, by its GUID (lowercase).
function Get-WmEsrtVersions {
    $out = @{}
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\HARDWARE\UEFI\ESRT' -ErrorAction SilentlyContinue)) {
        $v = (Get-ItemProperty -LiteralPath $k.PSPath -Name Version -ErrorAction SilentlyContinue).Version
        if ($null -ne $v) { $out[$k.PSChildName.Trim('{', '}').ToLowerInvariant()] = $v }
    }
    return $out
}

# BitLocker's protection of the system drive suspended for one restart: $true when it was on (to be resumed when
# nothing is installed), read back. A Windows without BitLocker's module has none to suspend. Its cmdlets are a script
# module's, which doesn't take this script's ErrorActionPreference: each is told to stop.
function Suspend-WmBiosBitLocker {
    if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) { return $false }
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    if ("$($v.ProtectionStatus)" -ne 'On') { return $false }
    Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1 -ErrorAction Stop | Out-Null
    if ("$((Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus)" -ne 'Off') {
        try { Resume-WmBiosBitLocker } catch { }
        throw 'BitLocker''s protection not suspended'
    }
    return $true
}

function Resume-WmBiosBitLocker {
    Resume-BitLocker -MountPoint $env:SystemDrive -ErrorAction Stop | Out-Null
    if ("$((Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus)" -ne 'On') {
        throw 'its protection still off'
    }
}

# An error's words, never empty.
function Get-WmErrorWords {
    param($ErrorRecord)
    $e = $ErrorRecord.Exception
    if ($e.Message) { return $e.Message }
    return '{0} 0x{1:X8}' -f $e.GetType().Name, $e.HResult
}

# BitLocker resumed when nothing was installed: $null, or why it wasn't (the restart then ends its suspension).
function Undo-WmBiosSuspend {
    param([bool]$Suspended)
    if (-not $Suspended) { return $null }
    try { Resume-WmBiosBitLocker; return $null } catch { return Get-WmErrorWords $_ }
}

# The maker's install, waited for with what it starts: its exit code.
function Invoke-WmBiosInstall {
    param($Update)
    $a = @{ FilePath = $Update.program; WorkingDirectory = $Update.dir; Wait = $true; PassThru = $true; WindowStyle = 'Hidden' }
    if ("$($Update.arguments)".Trim()) { $a.ArgumentList = "$($Update.arguments)" }
    return (Start-Process @a).ExitCode
}

# What the maker's exit code says: 'installed', 'unchanged: <why>' (nothing changed, not tried again), or 'failed'
# (maybe something staged). Dell's codes as its update packages' guide gives them (0 done, 2 and 6 a restart to
# finish it); HP's tool gives 0 (and 3010, a restart needed), Lenovo's 0 and 1 (its packages' success codes, rc="0,1");
# their others not documented: failed.
function Get-WmBiosOutcome {
    param([string]$Maker, [int]$Code)
    switch ($Maker) {
        'dell' {
            switch ($Code) {
                { $_ -in 0, 2, 6 } { return 'installed' }
                3 { return 'unchanged: the BIOS is this version or newer (Dell''s soft dependency error)' }
                4 { return 'unchanged: a requirement not met (Dell''s hard dependency error)' }
                5 { return 'unchanged: not for this computer (Dell''s qualification error)' }
                7 { return 'unchanged: the BIOS has a password (Dell''s password error)' }
                8 { return 'unchanged: a downgrade, which this BIOS refuses' }
            }
        }
        'hp' { if ($Code -in 0, 3010) { return 'installed' } }
        'lenovo' { if ($Code -in 0, 1) { return 'installed' } }
    }
    return 'failed'
}

# The makers' BIOS interfaces and the computer's own BIOS password, removed for the install (part 33d-3): the
# payload's, when it has them
foreach ($lib in 'WakeOnLan.ps1', 'BiosPassword.ps1') {
    $f = Join-Path $PSScriptRoot "lib\$lib"
    if (Test-Path -LiteralPath $f -PathType Leaf) { . $f }
}

# The minutes Windows Update's device firmware may take with the BIOS (its search online, download and install): the
# BIOS's own outcome is told within the agent's 45 minutes.
$script:WmBiosFirmwareMinutes = 15

# Windows Update's device firmware installed with the BIOS (v1.4, part 33d-2b, decided 2026-12-22: only with a maker's
# BIOS installed; never the system's own, lib\WindowsUpdate.ps1's Test-WmDeviceFirmware): its lines; whatever comes of
# it, the BIOS's outcome stands.
function Install-WmBiosDeviceFirmware {
    try {
        # Its time within the install's (the maker's may have taken much): 15 minutes at most, at least 4 kept for an
        # install Windows Update's service began to end (the restart not in the middle of a flash), and one more
        $left = $script:WmBiosBudgetMinutes - ((Get-Date) - $script:WmBiosStarted).TotalMinutes
        $minutes = [int][math]::Floor([math]::Min($script:WmBiosFirmwareMinutes, $left - 5))
        if ($minutes -lt 3) { return "Windows Update's device firmware not installed: too little of the install's time left" }
        $r = Invoke-WmDeviceFirmwareJob -Minutes $minutes -EndMinutes ([int][math]::Floor($left - $minutes - 1))
        if ($null -eq $r) { return "Windows Update's device firmware not installed: no answer in $minutes minutes" }
        if ([int]$r.Found -eq 0) { return 'Windows Update offers no device firmware' }
        $lines = @()
        $installed, $failed = @($r.Installed | Where-Object { $_ }), @($r.Failed | Where-Object { $_ })
        if ($installed.Count) { $lines += "Windows Update's device firmware installed: $($installed -join '; ')" }
        if ($failed.Count) { $lines += "Windows Update's device firmware not installed: $($failed -join '; ')" }
        return $lines
    } catch {
        return "Windows Update's device firmware not installed: $(Get-WmErrorWords $_)"
    }
}

# Install-WmDeviceFirmware (Lib's: lib\WindowsUpdate.ps1, another in the tests) in a process of its own (a PowerShell
# job), waited for Minutes at most: what came of it, or $null when it took longer, an install Windows Update's service
# began then waited for EndMinutes at most (its installer busy) before the job is stopped.
function Invoke-WmDeviceFirmwareJob {
    param([double]$Minutes, [double]$EndMinutes = 0, [string]$Lib = (Join-Path $PSScriptRoot 'lib\WindowsUpdate.ps1'))
    $job = Start-Job -ArgumentList $Lib -ScriptBlock {
        param($Lib)
        $ErrorActionPreference = 'Stop'
        . $Lib
        Install-WmDeviceFirmware
    }
    try {
        if (-not (Wait-Job -Job $job -Timeout ([int][math]::Ceiling($Minutes * 60)))) {
            $until = (Get-Date).AddMinutes($EndMinutes)
            try {
                $installer = New-Object -ComObject Microsoft.Update.Installer
                while ($installer.IsBusy -and (Get-Date) -lt $until) { Start-Sleep -Seconds 10 }
            } catch { }
            # Ended meanwhile: what came of it, or its error (an install begun after the installer was free is stopped
            # with the job)
            if ($job.State -notin 'Completed', 'Failed') { return $null }
        }
        return Receive-Job -Job $job -ErrorAction Stop
    } finally {
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
}

# The install: its lines, then its exit code (the agent's).
function Invoke-WmBiosUpdate {
    param([string]$Data)
    $ran = $false
    $suspended = $false
    $lock = $null
    $pw = $null
    $note = ''   # (a Lenovo tried without its password)
    # The BIOS password removed for the install set back when nothing is installed, or the install failed: its line
    $back = { if ($pw -and $pw.Removed) { $pw.Removed = $false; Restore-WmBiosPassword -Maker $u.maker -Password $pw.Password } }   # (never throws)
    try {
        $u = ConvertFrom-WmBiosData $Data
        if (-not $u.program -or -not (Test-Path -LiteralPath $u.program -PathType Leaf)) {
            Write-Output "not installed: its program isn't there ($($u.program))"
            return 11
        }
        if ($problem = Get-WmBiosPowerProblem) {
            Write-Output "not installed, $problem`: its notice again in the next window"
            return 10
        }
        # Two of the system's firmware never staged together (the decision of 2026-12-22): Windows' own first, the
        # agent restarting for it (decided 2026-12-23)
        if (($pending = @(Get-WmPendingFirmware)).Count) {
            Write-Output "not installed, firmware Windows staged waits for a restart ($($pending -join ', '))"
            return 12
        }
        # A Dell's or an HP's password removed for it (never on the maker's command line), a Lenovo's BIOS let to
        # flash without its own, the BIOS's lock held to the end (the job bios-password doesn't set one meanwhile)
        if (Get-Command Remove-WmBiosPasswordForFlash -ErrorAction SilentlyContinue) {
            $lock = Enter-WmBiosLock -WaitSeconds 120
            if (-not $lock) {
                Write-Output 'not installed, another run changes the BIOS password now: its notice again in the next window'
                return 10
            }
            $pw = Remove-WmBiosPasswordForFlash -Maker $u.maker
            if (-not $pw.Code -and (Get-Command Enable-WmLenovoFlash -ErrorAction SilentlyContinue)) {
                $lf = Enable-WmLenovoFlash -Maker $u.maker
                if ($lf.Code) { $pw = $lf } elseif ($lf.Line) { $note = ", $($lf.Line)" }
            }
            if ($pw.Code) {
                $next = if ($pw.Code -eq 10) { ', its notice again in the next window' } else { '' }
                Write-Output "not installed, $($pw.Line)$next"
                return $pw.Code
            }
        }
        $suspended = Suspend-WmBiosBitLocker
        $code = Invoke-WmBiosInstall $u   # not started (it throws): nothing changed
        $ran = $true
        $outcome = Get-WmBiosOutcome -Maker $u.maker -Code $code
        if ($outcome -eq 'installed') {
            $b = if ($suspended) { ', BitLocker suspended for the restart' } else { '' }
            if ($pw -and $pw.Removed) { $b += ', the BIOS password removed for it (the computer''s own set after the restart)' }
            Write-Output "installed $($u.version) ($($u.maker)'s exit code $code)$b$note"
            Install-WmBiosDeviceFirmware
            return 0
        }
        if ($outcome -like 'unchanged: *') {
            Write-Output "$($outcome.Substring(11)) ($($u.maker)'s exit code $code)"
            & $back
            if ($why = Undo-WmBiosSuspend $suspended) {
                Write-Output "BitLocker not resumed ($why): the restart ends its suspension"
                return 1
            }
            return 11
        }
        Write-Output "the maker's install failed ($($u.maker)'s exit code $code)$note"
        & $back
        return 1
    } catch {
        $msg = Get-WmErrorWords $_
        if (-not $ran) {   # nothing changed: BitLocker resumed, not tried again
            Write-Output "not installed: $msg"
            & $back
            if ($why = Undo-WmBiosSuspend $suspended) {
                Write-Output "BitLocker not resumed ($why): the restart ends its suspension"
                return 1
            }
            return 11
        }
        Write-Output "the install failed: $msg"
        & $back
        return 1
    } finally {
        Exit-WmBiosLock $lock
    }
}

if ($NoRun) { return }
$out = @(Invoke-WmBiosUpdate -Data $Data)   # its lines, then its exit code
$out | Select-Object -SkipLast 1
exit [int]$out[-1]
