# wmanager library: wake-on-lan, revision 2
# Wake-on-LAN: the cable adapters wake the computer on a magic packet; Fast Startup off; the BIOS's wake on LAN on.
#
# Group script: wmanager runs it as SYSTEM once, and again whenever this file changes or the value of a secret it
# names does. For the wake action (Actions approved in advance), which sends the magic packet to a computer that is
# off. Each cable adapter (a dock's too; Wi-Fi doesn't wake a computer that is off) wakes on a magic packet, by its
# driver's own keywords (*WakeOnMagicPacket; Realtek's S5WakeOnLan and Intel's EnablePME when it has them), and may
# wake the computer, only on a magic packet. Fast Startup goes off: after it many adapters don't wake from a shutdown
# (the power item with DisableFastStartup $false turns it on again; a group policy requiring it keeps it on). On a
# Dell, Lenovo or HP the BIOS's own wake on LAN goes on through the maker's WMI interface, which the BIOS brings
# (Dell: Deep Sleep off too; Lenovo: a ThinkPad's dock too; HP: a desktop's S5 wake on LAN on, starting from its disk,
# S5 maximum power savings off). A Dell or HP set to start from the network (PXE) on a magic packet starts from the
# disk; a Lenovo starts from what its network boot setting says, left as it is. With the BIOS's administrator password
# when one is set: the computer's own, which the job bios-password sets, when the agent holds one (revision 2); else
# the company's, its secret's name in BiosPasswordSecret and in a "# wmanager-secrets:" line under this header. While
# the job bios-password changes the computer's own, a BIOS that has a password is left until the next run (exit 75;
# the adapters are set), and one of them at a time changes the BIOS. Another maker's BIOS, or an older one without the
# interface, is set by hand (the output says so). Everything takes effect after the next restart; the adapters aren't
# restarted (the connection stays). A computer without a cable adapter now is left alone, without an error (exit 75:
# tried again at the next run, a dock plugged in later). An adapter or the BIOS failing doesn't stop the rest: the run
# fails after them, saying which. Removing the script doesn't undo it. Needs the payload of v1.4 (lib\WakeOnLan.ps1; lib\BiosPassword.ps1 for the computer's own
# password).
$ErrorActionPreference = 'Stop'

# --- Settings -----------------------------------------------------------------------------------------------
$DisableFastStartup = $true         # $false: Fast Startup left as it is (many adapters then don't wake from a shutdown)
$Bios               = $true         # $false: the BIOS left as it is (its wake on LAN set by hand)
$BiosPasswordSecret = ''            # the BIOS's administrator password's secret, when one is set and the computer has none of its own, named in a wmanager-secrets line
# ------------------------------------------------------------------------------------------------------------

$lib = Join-Path $env:ProgramData 'wmanager\lib'
. (Join-Path $lib 'WakeOnLan.ps1')

if ([string]$env:WMANAGER_SCRIPT -notmatch '^groups/[^/]+/scripts/[^/]+$') { throw 'the wake-on-lan item runs as a group script (in its scripts folder)' }
$adapters = @(Get-WmCableAdapters)
if ($adapters.Count -eq 0) {
    Write-Output 'No cable adapter now: nothing wakes this computer on a magic packet (tried again at the next run).'
    exit 75
}
$password = ''
if ($Bios -and $BiosPasswordSecret) {
    $password = [Environment]::GetEnvironmentVariable('WMANAGER_SECRET_' + $BiosPasswordSecret.ToUpperInvariant())
    if (-not $password) { throw "the secret $BiosPasswordSecret isn't given to this script: name it in a wmanager-secrets line" }
}
$failed = @()
foreach ($a in $adapters) {
    try { Write-Output (Set-WmAdapterWake -Adapter $a) }
    catch { $failed += "$($a.Name): $($_.Exception.Message)" }
}
if ($DisableFastStartup) {
    switch (Set-WmFastStartupOff) {
        'on' { Write-Output 'Fast Startup: turned off.' }
        'off' { Write-Output 'Fast Startup: off.' }
        'policy' { Write-Output 'Fast Startup: a group policy requires it, so it stays on (many adapters then don''t wake from a shutdown).' }
    }
}
# The BIOS: with the computer's own password (the job bios-password) before the company's; while that changes, left
# unless it has none (one item at a time changes the BIOS: its password's lock)
$changing = $false
$biosFailed = ''
if ($Bios) {
    $lock = $null
    $busy = $false
    try {
        if (Test-Path -LiteralPath (Join-Path $lib 'BiosPassword.ps1') -PathType Leaf) {
            . (Join-Path $lib 'BiosPassword.ps1')
            $lock = Enter-WmBiosLock
            if (-not $lock) {
                $busy = $true   # (another item changes the BIOS now: not looked at)
            } else {
                $own = Get-WmBiosOwnPassword
                if ($own.Changing) { $changing = $true } elseif ($own.Password) { $password = $own.Password }
            }
        }
        if ($changing) {
            $maker = Get-WmBiosMaker
            if (-not $maker -or -not (Test-WmBiosPassword -Maker $maker)) { $changing = $false; $password = '' }
        }
        if ($busy) { $changing = $true }
        if ($changing) {
            Write-Output 'BIOS: its password is being changed (the job bios-password): its wake on LAN is set at the next run.'
        } else {
            foreach ($line in @(Set-WmBiosWake -Password $password)) { Write-Output $line }
        }
    } catch {
        $biosFailed = $_.Exception.Message
    } finally {
        if ($lock) { Exit-WmBiosLock $lock }
    }
}
$errors = @()
if ($failed.Count -gt 0) { $errors += "an adapter wasn't set: $($failed -join '; ')" }
if ($biosFailed) { $errors += "the BIOS wasn't set: $biosFailed" }
if ($errors.Count -gt 0) { throw ($errors -join '; ') }
Write-Output 'Wake-on-LAN takes effect after the next restart.'
if ($changing) { exit 75 }
exit 0
