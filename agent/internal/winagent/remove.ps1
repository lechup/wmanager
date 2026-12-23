# wmanager-agent's removal of the payload (v1.3, 26c; docs/agent.md "The program on Windows"), built into the agent
# and run by `wmanager-agent uninstall` before C:\ProgramData\wmanager is emptied: the payload's tasks, stopped and
# deleted, and the network profiles wmanager made (decided 2026-12-14 and 2026-12-15: removed, so nothing is left
# pointing at a file in that folder, nor a company's network on a computer it let go of). The tasks through the Task
# Scheduler's COM: the ScheduledTasks module may take minutes to load as SYSTEM (trial 42). Compatible with Windows
# PowerShell 5.1.

# The payload's tasks (\wmanager\, lib\Task.ps1), each stopped while it runs, then deleted, then their folder; no
# folder: nothing to do. $Service: the Task Scheduler's COM object (the tests give their own).
function Remove-WmPayloadTasks {
    param($Service)
    if (-not $Service) {
        $Service = New-Object -ComObject Schedule.Service
        $Service.Connect()
    }
    $top = $Service.GetFolder('\')
    if (-not @($top.GetFolders(0) | Where-Object { $_.Name -eq 'wmanager' }).Count) { return }
    $f = $Service.GetFolder('\wmanager')
    foreach ($t in @($f.GetTasks(1))) {
        if ($t.State -eq 4) { $t.Stop(0) } # running
        $f.DeleteTask($t.Name, 0)
    }
    $top.DeleteFolder('wmanager', 0)
}

# The network profiles the payload made (v1.3, 26c, decided 2026-12-15: all of them), each removed with the payload's
# own Remove-WmProfile and its record let go of (lib\Profiles.ps1: Wi-Fi networks, Windows' VPN connections,
# WireGuard's tunnels, OpenVPN's configurations), when $Lib is given: the payload's scripts, which the agent found
# the administrators' only (none: a folder not wmanager's, whose scripts aren't run). Then any WireGuard tunnel
# service still running a file of wmanager's folder $Root, and the payload's registry key (Clear-WmPayloadKey).
# Each is tried; throws when one stays, saying which.
function Remove-WmPayloadProfiles {
    param([Parameter(Mandatory = $true)][string]$Root, [string]$Lib)
    $failed = @()
    if ($Lib) {
        $records = @()
        try {
            . (Join-Path $Lib 'Profiles.ps1')
            $records = @(Get-WmProfiles)
        } catch { $failed += "the profiles' records: $($_.Exception.Message)" }
        foreach ($r in $records) {
            try {
                Remove-WmProfile -Kind $r.Kind -Name $r.Name
                Unregister-WmProfile -Kind $r.Kind -Name $r.Name -Source $r.Source
            } catch { $failed += "$($r.Kind) $($r.Name): $($_.Exception.Message)" }
        }
    }
    $dir = Join-Path $Root 'state\wireguard\'
    $exe = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
    $services = @()
    try { $services = @(Get-WmTunnelServices) } catch { $failed += "WireGuard's tunnel services: $($_.Exception.Message)" }
    foreach ($s in $services) {
        if ($s.Image.IndexOf($dir, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        try {
            Start-Process -FilePath $exe -ArgumentList @('/uninstalltunnelservice', $s.Name) -Wait -WindowStyle Hidden
            for ($i = 0; $i -lt 40 -and (Get-Service -Name "WireGuardTunnel`$$($s.Name)" -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
            if (Get-Service -Name "WireGuardTunnel`$$($s.Name)" -ErrorAction SilentlyContinue) { throw 'its service is still there' }
        } catch { $failed += "wireguard $($s.Name): $($_.Exception.Message)" }
    }
    try { Clear-WmPayloadKey } catch { $failed += "the registry key: $($_.Exception.Message)" }
    if ($failed.Count) { throw ('not removed: ' + ($failed -join '; ')) }
}

# The payload's registry key (HKLM\SOFTWARE\wmanager) cleared: its restart's flag, the BIOS update's mark and its flash
# waiting with the BIOS password removed or a Lenovo's setting changed (all volatile), its profiles' records once none
# is left (a record of a profile that stayed is kept: an enrollment after it removes that again), the key once empty.
function Clear-WmPayloadKey {
    $lm = [Microsoft.Win32.Registry]::LocalMachine
    $lm.DeleteSubKeyTree('SOFTWARE\wmanager\RebootRequired', $false)
    $lm.DeleteSubKeyTree('SOFTWARE\wmanager\BIOSUpdateBoot', $false)
    $lm.DeleteSubKeyTree('SOFTWARE\wmanager\BiosFlashWaits', $false)
    $lm.DeleteSubKeyTree('SOFTWARE\wmanager\BiosSettingWaits', $false)
    foreach ($sub in @('SOFTWARE\wmanager\Profiles', 'SOFTWARE\wmanager')) {
        $k = $lm.OpenSubKey($sub)
        if (-not $k) { continue }
        try { $left = $k.ValueCount + $k.SubKeyCount } finally { $k.Close() }
        if (-not $left) { $lm.DeleteSubKey($sub, $false) }
    }
}

# WireGuard's tunnel services: their names and the program line each runs.
function Get-WmTunnelServices {
    $services = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    try {
        foreach ($n in @($services.GetSubKeyNames() | Where-Object { $_ -like 'WireGuardTunnel$*' })) {
            $k = $services.OpenSubKey($n)
            try { $image = [string]$k.GetValue('ImagePath', '') } finally { $k.Close() }
            [pscustomobject]@{ Name = $n.Substring('WireGuardTunnel$'.Length); Image = $image }
        }
    } finally { $services.Close() }
}
