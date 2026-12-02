# The network profiles wmanager made on this computer (v1.1, requirements 39 and 40; decided 2026-12-02: the full
# cleanup). Each library item that makes a Wi-Fi network or a VPN records it by the script that made it
# (WMANAGER_SCRIPT, its path in the state): a profile whose script the computer no longer has (the item removed from
# the group, the computer out of the group) is removed at the next run of the group scripts (Invoke-WmGroupScripts),
# and an item that made one under another name (its network renamed) removes that one itself (Sync-WmProfiles).
# Dot-sourced by the payload (lib\Managed.ps1) and by the items, from %ProgramData%\wmanager\lib.
# Compatible with Windows PowerShell 5.1.

$script:WmProfilesKey = 'SOFTWARE\wmanager\Profiles'

# The profiles recorded: Kind (wifi, vpn, wireguard, openvpn), Name, Source (the script's path).
function Get-WmProfiles {
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($script:WmProfilesKey)
    if (-not $k) { return @() }
    try {
        return @(foreach ($v in $k.GetValueNames()) {
            $p = $v.Split([char[]]'|', 2)
            if ($p.Count -eq 2) { [pscustomobject]@{ Kind = $p[0]; Name = $p[1]; Source = [string]$k.GetValue($v) } }
        })
    } finally { $k.Close() }
}

# Records a profile made by the script at $Source.
function Register-WmProfile {
    param([Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][string]$Name,
          [Parameter(Mandatory = $true)][string]$Source)
    $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($script:WmProfilesKey)
    try { $k.SetValue("$Kind|$Name", $Source, [Microsoft.Win32.RegistryValueKind]::String) } finally { $k.Close() }
}

function Unregister-WmProfile {
    param([Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][string]$Name)
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($script:WmProfilesKey, $true)
    if (-not $k) { return }
    try { $k.DeleteValue("$Kind|$Name", $false) } finally { $k.Close() }
}

# Whether Windows has a Wi-Fi profile of that name (for all users or any interface).
function Test-WmWifiProfile {
    param([Parameter(Mandatory = $true)][string]$Name)
    $null = & netsh.exe wlan show profiles "name=$Name" 2>&1
    return ($LASTEXITCODE -eq 0)
}

# Removes a profile from Windows; throws when it stays (Windows' service not running: tried again next time).
function Remove-WmProfile {
    param([Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][string]$Name)
    switch ($Kind) {
        'wifi' {
            if ((Get-Service -Name 'WlanSvc' -ErrorAction SilentlyContinue).Status -ne 'Running') {
                if (-not (Get-Service -Name 'WlanSvc' -ErrorAction SilentlyContinue)) { return }   # no Wi-Fi: none to remove
                throw "the Wi-Fi service (WlanSvc) isn't running: the profile $Name stays until the next run"
            }
            $out = & netsh.exe wlan delete profile "name=$Name" 2>&1
            if ($LASTEXITCODE -ne 0 -and (Test-WmWifiProfile -Name $Name)) { throw "netsh: $(@($out) -join ' ')" }
        }
        default { throw "a profile of an unknown kind: $Kind" }
    }
}

# An item's own profiles of a kind: those its script recorded under another name than $Keep removed (a network
# renamed), the rest kept.
function Sync-WmProfiles {
    param([Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][string]$Source,
          [AllowEmptyCollection()][string[]]$Keep = @())
    foreach ($p in @(Get-WmProfiles | Where-Object { $_.Kind -eq $Kind -and $_.Source -eq $Source -and $Keep -notcontains $_.Name })) {
        Remove-WmProfile -Kind $p.Kind -Name $p.Name
        Unregister-WmProfile -Kind $p.Kind -Name $p.Name
        Write-Output "Removed the $($p.Kind) profile $($p.Name), which this script made before."
    }
}

# The payload's cleanup: the profiles whose script the computer no longer has ($Scripts: the paths it has) removed.
# One that can't be removed now stays recorded and is tried again at the next run.
function Remove-WmStaleProfiles {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Scripts)
    try { $all = @(Get-WmProfiles) } catch { Write-WmLog -Key 'profiles.read_failed' -Arguments @(Get-WmErrorText $_) -Level warn; return }
    foreach ($p in $all) {
        if ($Scripts -contains $p.Source) { continue }
        try {
            Remove-WmProfile -Kind $p.Kind -Name $p.Name
            Unregister-WmProfile -Kind $p.Kind -Name $p.Name
            Write-WmLog -Key 'profiles.removed' -Arguments @($p.Kind, $p.Name, $p.Source)
        } catch {
            Write-WmLog -Key 'profiles.remove_failed' -Arguments @($p.Kind, $p.Name, (Get-WmErrorText $_)) -Level warn
        }
    }
}
