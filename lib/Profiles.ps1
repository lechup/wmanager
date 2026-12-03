# The network profiles wmanager made on this computer (v1.1, requirements 39 and 40; decided 2026-12-02: the full
# cleanup). Each library item that makes a Wi-Fi network or a VPN records it by the script that made it
# (WMANAGER_SCRIPT, its path in the state), one record per script: a profile two groups' scripts make stays while
# either has it. After the group scripts' run (Invoke-WmGroupScripts), a record whose script the computer no longer
# has (the item removed from the group, the computer out of the group) goes, and the profile with its last record; an
# item that made one under another name (its network renamed) lets go of that one itself (Sync-WmProfiles).
# Dot-sourced by the payload (lib\Managed.ps1) and by the items, from %ProgramData%\wmanager\lib.
# Compatible with Windows PowerShell 5.1.

$script:WmProfilesKey = 'SOFTWARE\wmanager\Profiles'

# The records: Kind (wifi, vpn, wireguard, openvpn), Name, Source (the script's path), one per script.
function Get-WmProfiles {
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($script:WmProfilesKey)
    if (-not $k) { return @() }
    try {
        # Kind|Name|Source: a name may have a | of its own, a kind and a path (a state's) never do
        return @(foreach ($v in $k.GetValueNames()) {
            $first, $last = $v.IndexOf('|'), $v.LastIndexOf('|')
            if ($first -gt 0 -and $last -gt $first) {
                [pscustomobject]@{ Kind = $v.Substring(0, $first); Name = $v.Substring($first + 1, $last - $first - 1); Source = $v.Substring($last + 1) }
            }
        })
    } finally { $k.Close() }
}

# Records a profile made by the script at $Source (before it is made: a failure after leaves a record the cleanup
# finds nothing for, never a profile without one).
function Register-WmProfile {
    param([Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][string]$Name,
          [Parameter(Mandatory = $true)][string]$Source)
    $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($script:WmProfilesKey)
    try { $k.SetValue("$Kind|$Name|$Source", $Source, [Microsoft.Win32.RegistryValueKind]::String) } finally { $k.Close() }
}

function Unregister-WmProfile {
    param([Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][string]$Name,
          [Parameter(Mandatory = $true)][string]$Source)
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($script:WmProfilesKey, $true)
    if (-not $k) { return }
    try { $k.DeleteValue("$Kind|$Name|$Source", $false) } finally { $k.Close() }
}

# The files of Windows' Wi-Fi profiles of that name, of every interface (one unplugged or off too).
function Get-WmWifiProfileFiles {
    param([Parameter(Mandatory = $true)][string]$Name)
    $dir = Join-Path $env:ProgramData 'Microsoft\Wlansvc\Profiles\Interfaces'
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $dir -Recurse -Filter '*.xml' -File -ErrorAction SilentlyContinue | Where-Object {
        try { ([xml][IO.File]::ReadAllText($_.FullName)).WLANProfile.name -ceq $Name } catch { $false }
    })
}

# Removes a profile from Windows; throws when it stays (tried again next time). A Wi-Fi profile: netsh while the
# service runs; then any file of it left (an interface unplugged or off, the service stopped) removed itself.
function Remove-WmProfile {
    param([Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][string]$Name)
    switch ($Kind) {
        'wifi' {
            $files = @(Get-WmWifiProfileFiles -Name $Name)
            if ($files.Count -eq 0) { return }
            if ((Get-Service -Name 'WlanSvc' -ErrorAction SilentlyContinue).Status -eq 'Running' -and $Name -notmatch '"') {
                $null = & netsh.exe wlan delete profile "name=$Name" 2>&1
            }
            foreach ($f in @(Get-WmWifiProfileFiles -Name $Name)) { Remove-Item -LiteralPath $f.FullName -Force }
            if (@(Get-WmWifiProfileFiles -Name $Name).Count -gt 0) { throw "the Wi-Fi profile $Name is still there" }
        }
        'vpn' {   # Windows' own VPN connection (lib\Vpn.ps1); one in use isn't removed: tried again next time
            if (-not (Get-VpnConnection -AllUserConnection -Name $Name -ErrorAction SilentlyContinue)) { return }
            Remove-VpnConnection -AllUserConnection -Name $Name -Force -ErrorAction Stop
        }
        'wireguard' {   # a WireGuard tunnel's service and file (lib\WireGuard.ps1); the computer's key stays
            . (Join-Path $PSScriptRoot 'WireGuard.ps1')
            Remove-WmWireGuardTunnel -Name $Name
        }
        'openvpn' {   # an OpenVPN configuration and its login's file (lib\OpenVpn.ps1)
            . (Join-Path $PSScriptRoot 'OpenVpn.ps1')
            Remove-WmOpenVpnConfig -Name $Name
        }
        default { throw "a profile of an unknown kind: $Kind" }
    }
}

# A record let go of: the profile removed with its last record ($true then; $false: another script still has it).
function Remove-WmProfileRecord {
    param([Parameter(Mandatory = $true)]$Record, [AllowEmptyCollection()][object[]]$Others = @())
    $last = -not @($Others | Where-Object { $_.Kind -eq $Record.Kind -and $_.Name -eq $Record.Name -and $_.Source -ne $Record.Source }).Count
    if ($last) { Remove-WmProfile -Kind $Record.Kind -Name $Record.Name }
    Unregister-WmProfile -Kind $Record.Kind -Name $Record.Name -Source $Record.Source
    return $last
}

# An item's own records of a kind: those of its script under another name than $Keep let go (a network renamed).
function Sync-WmProfiles {
    param([Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][string]$Source,
          [AllowEmptyCollection()][string[]]$Keep = @())
    $all = @(Get-WmProfiles)
    foreach ($p in @($all | Where-Object { $_.Kind -eq $Kind -and $_.Source -eq $Source -and $Keep -notcontains $_.Name })) {
        $last = Remove-WmProfileRecord -Record $p -Others $all
        $all = @($all | Where-Object { -not ($_.Kind -eq $p.Kind -and $_.Name -eq $p.Name -and $_.Source -eq $p.Source) })
        if ($last) { Write-Output "Removed the $($p.Kind) profile $($p.Name), which this script made before." }
        else { Write-Output "The $($p.Kind) profile $($p.Name), which this script made before, stays: another script has it." }
    }
}

# After the group scripts ran: what a profile needs that may go by itself repaired (OpenVPN's automatic service, which
# an upgrade of OpenVPN makes disabled again), for each kind that has such a need.
function Repair-WmProfiles {
    try { $all = @(Get-WmProfiles) } catch { return }
    if (@($all | Where-Object { $_.Kind -eq 'openvpn' }).Count) {
        . (Join-Path $PSScriptRoot 'OpenVpn.ps1')
        if (@(Get-ChildItem -LiteralPath (Get-WmOpenVpnDir 'auto') -Filter '*.ovpn' -File -ErrorAction SilentlyContinue).Count) {
            try { if (Repair-WmOpenVpnService) { Write-WmLog -Key 'profiles.repaired' -Arguments @('OpenVPNService') -Level warn } }
            catch { Write-WmLog -Key 'profiles.repair_failed' -Arguments @('OpenVPNService', (Get-WmErrorText $_)) -Level warn }
        }
    }
}

# The payload's cleanup, after the group scripts ran: the records whose script the computer no longer has ($Scripts:
# the paths it has) let go of. One whose profile can't be removed now stays and is tried again at the next run.
function Remove-WmStaleProfiles {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Scripts)
    try { $all = @(Get-WmProfiles) } catch { Write-WmLog -Key 'profiles.read_failed' -Arguments @(Get-WmErrorText $_) -Level warn; return }
    foreach ($p in @($all | Where-Object { $Scripts -notcontains $_.Source })) {
        try {
            $last = Remove-WmProfileRecord -Record $p -Others $all
            $all = @($all | Where-Object { -not ($_.Kind -eq $p.Kind -and $_.Name -eq $p.Name -and $_.Source -eq $p.Source) })
            if ($last) { Write-WmLog -Key 'profiles.removed' -Arguments @($p.Kind, $p.Name, $p.Source) }
            else { Write-WmLog -Key 'profiles.kept' -Arguments @($p.Kind, $p.Name, $p.Source) }
        } catch {
            Write-WmLog -Key 'profiles.remove_failed' -Arguments @($p.Kind, $p.Name, (Get-WmErrorText $_)) -Level warn
        }
    }
}
