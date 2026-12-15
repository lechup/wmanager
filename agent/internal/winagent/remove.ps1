# wmanager-agent's removal of the payload (v1.3, 26c; docs/agent.md "The program on Windows"), built into the agent
# and run by `wmanager-agent uninstall` before C:\ProgramData\wmanager is emptied: the payload's tasks, stopped and
# deleted, and the VPN tunnels wmanager made, whose files are in that folder (decided 2026-12-14: removed, so nothing
# is left pointing at a file a later one could take the place of). Through the Task Scheduler's COM: the
# ScheduledTasks module may take minutes to load as SYSTEM (trial 42). Compatible with Windows PowerShell 5.1.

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

# The VPN tunnels wmanager made: those the network profiles' records name (lib\Profiles.ps1: WireGuard's service
# and file, OpenVPN's configuration and login file), then any WireGuard tunnel service still running a file of
# wmanager's folder. The computer's WireGuard key goes with the folder. Throws when one stays.
function Remove-WmPayloadTunnels {
    param([Parameter(Mandatory = $true)][string]$Root)
    $failed = @()
    $lib = Join-Path $Root 'lib\Profiles.ps1'
    if (Test-Path -LiteralPath $lib -PathType Leaf) {
        . $lib
        foreach ($r in @(Get-WmProfiles | Where-Object { $_.Kind -eq 'wireguard' -or $_.Kind -eq 'openvpn' })) {
            try {
                Remove-WmProfile -Kind $r.Kind -Name $r.Name
                Unregister-WmProfile -Kind $r.Kind -Name $r.Name -Source $r.Source
            } catch { $failed += "$($r.Kind) $($r.Name): $($_.Exception.Message)" }
        }
    }
    $dir = Join-Path $Root 'state\wireguard\'
    $exe = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
    foreach ($s in @(Get-WmTunnelServices)) {
        if ($s.Image.IndexOf($dir, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        try {
            Start-Process -FilePath $exe -ArgumentList @('/uninstalltunnelservice', $s.Name) -Wait -WindowStyle Hidden
            for ($i = 0; $i -lt 40 -and (Get-Service -Name "WireGuardTunnel`$$($s.Name)" -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
            if (Get-Service -Name "WireGuardTunnel`$$($s.Name)" -ErrorAction SilentlyContinue) { throw 'its service is still there' }
        } catch { $failed += "wireguard $($s.Name): $($_.Exception.Message)" }
    }
    if ($failed.Count) { throw ('VPN tunnels not removed: ' + ($failed -join '; ')) }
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
