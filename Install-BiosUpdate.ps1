# The BIOS update's install (v1.4, part 33d-2; docs/agent.md "A BIOS update in the window"), run by wmanager-agent's
# service as SYSTEM at the end of the restart's notice, just before the restart, with the update it fetched and
# checked (-Data: its JSON in base64, the agent's BIOSUpdate: the maker, the version, the folder, the program and its
# arguments, the maker's own restart left out). In turn: the computer on mains power, its battery charged enough for
# the makers' tools; BitLocker's protection of the system drive suspended for one restart (the flash changes what the
# TPM measures); the maker's install, waited for with all it starts. Its exit code, the agent's: 0 installed (the
# restart at once); 10 not on mains power (nothing changed: its notice again in the next window); 11 not installed for
# a reason another window won't change (nothing changed, BitLocker resumed: the reason on the output); any other (1)
# failed after the maker's install ran, which may have staged something: the agent restarts the computer, BitLocker
# still suspended for that restart. Its lines, in English, are the agent's log.
param(
    [Parameter(Mandatory = $true)][string]$Data,
    [switch]$NoRun   # the functions only (the tests)
)

$ErrorActionPreference = 'Stop'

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
    $percent = -1
    if ($p.BatteryLifePercent -ge 0 -and $p.BatteryLifePercent -le 1) { $percent = [int][math]::Round($p.BatteryLifePercent * 100) }
    return [pscustomobject]@{
        Online  = $p.PowerLineStatus -eq [Windows.Forms.PowerLineStatus]::Online
        Battery = -not ($p.BatteryChargeStatus -band [Windows.Forms.BatteryChargeStatus]::NoSystemBattery)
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

# BitLocker's protection of the system drive suspended for one restart: $true when it was on (to be resumed when
# nothing is installed). A Windows without BitLocker's module has none to suspend.
function Suspend-WmBiosBitLocker {
    if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) { return $false }
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
    if (-not $v -or "$($v.ProtectionStatus)" -ne 'On') { return $false }
    Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1 | Out-Null
    return $true
}

function Resume-WmBiosBitLocker {
    Resume-BitLocker -MountPoint $env:SystemDrive | Out-Null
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
# finish it); HP's and Lenovo's tools give 0 (HP's also 3010, a restart needed), their others not documented: failed.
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
        'lenovo' { if ($Code -eq 0) { return 'installed' } }
    }
    return 'failed'
}

# The install: its lines, then its exit code (the agent's).
function Invoke-WmBiosUpdate {
    param([string]$Data)
    $ran = $false
    $suspended = $false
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
        $suspended = Suspend-WmBiosBitLocker
        $code = Invoke-WmBiosInstall $u   # not started (it throws): nothing changed
        $ran = $true
        $outcome = Get-WmBiosOutcome -Maker $u.maker -Code $code
        if ($outcome -eq 'installed') {
            $b = if ($suspended) { ', BitLocker suspended for the restart' } else { '' }
            Write-Output "installed $($u.version) ($($u.maker)'s exit code $code)$b"
            return 0
        }
        if ($outcome -like 'unchanged: *') {
            if ($suspended) { Resume-WmBiosBitLocker }
            Write-Output "$($outcome.Substring(11)) ($($u.maker)'s exit code $code)"
            return 11
        }
        Write-Output "the maker's install failed ($($u.maker)'s exit code $code)"
        return 1
    } catch {
        $msg = $_.Exception.Message
        if (-not $ran) {   # nothing changed: BitLocker resumed, not tried again
            if ($suspended) { try { Resume-WmBiosBitLocker } catch { $msg += "; BitLocker not resumed: $($_.Exception.Message)" } }
            Write-Output "not installed: $msg"
            return 11
        }
        Write-Output "the install failed: $msg"
        return 1
    }
}

if ($NoRun) { return }
$out = @(Invoke-WmBiosUpdate -Data $Data)   # its lines, then its exit code
$out | Select-Object -SkipLast 1
exit [int]$out[-1]
