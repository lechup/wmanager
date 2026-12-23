# Windows Update through its own API (the COM object Microsoft.Update.Session, no module to install; v1.1,
# requirement 15, docs/v1.1.md). The updates wmanager installs (decided 2026-12-02): security, critical, update
# rollups, definitions and the plain updates, not those Windows offers as optional (browse only), not drivers (unless
# the state includes them) and not new versions of Windows (feature upgrades: the staged rollouts', requirement 32).
# Never firmware (a BIOS's, a dock's, a disk's), which Windows Update gives as a driver (decided 2026-12-17, v1.4
# part 33): only by the signed job bios-update, a device's with its maker's BIOS (Install-WmDeviceFirmware).

# The kinds by Windows Update's classification ids (the same in every language), in the order a kind is taken when
# an update has more than one.
$script:WmUpdateKinds = [ordered]@{
    '3689bdc8-b205-4af4-8d4a-a63924c5e9d5' = 'upgrade'      # Upgrades (feature updates: a new version of Windows)
    'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0' = 'driver'       # Drivers
    'b54e7d24-7add-428f-8b75-90a396fa584f' = 'feature'      # Feature Packs
    'e0789628-ce08-4437-be74-2495b842f43b' = 'definition'   # Definition Updates (Defender's)
    '0fa1201d-4330-4fa8-8ae9-b877473b6441' = 'security'     # Security Updates
    'e6cf1350-c01b-414d-a61f-263d14d133b4' = 'critical'     # Critical Updates
    '28bc880e-0592-4cbf-8f95-c79b17911d5f' = 'rollup'       # Update Rollups
    'cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83' = 'update'       # Updates
}

# The kinds wmanager installs; a driver only when the state includes them.
$script:WmUpdateWanted = @('security', 'critical', 'rollup', 'definition', 'update')

# An update's kind, from its categories (one of $WmUpdateKinds' values, or 'other'); a driver of the device class
# Firmware (its DriverClass, which only a driver's update has: a BIOS's capsule) or naming firmware in its title or
# model (a dock's, a disk's, given as a driver of the device's own class) is 'firmware', which the scheduled update
# never installs (a device's comes only with a BIOS update from its maker, Test-WmDeviceFirmware).
function Get-WmUpdateKind {
    param([Parameter(Mandatory = $true)]$Update)
    $ids = @(foreach ($c in @($Update.Categories)) { if ($c) { ([string]$c.CategoryID).ToLowerInvariant() } })
    foreach ($id in $script:WmUpdateKinds.Keys) {
        if ($ids -contains $id) {
            $kind = $script:WmUpdateKinds[$id]
            if ($kind -eq 'driver' -and ("$($Update.DriverClass)".Trim() -eq 'Firmware' -or
                    "$($Update.Title) $($Update.DriverModel)" -match '\bfirmware\b')) { return 'firmware' }
            return $kind
        }
    }
    return 'other'
}

# Whether wmanager installs the update: of a kind it installs, not optional (browse only), not one asking for the
# user's input.
function Test-WmUpdateWanted {
    param([Parameter(Mandatory = $true)]$Update, [switch]$Drivers)
    if ($Update.BrowseOnly -or $Update.InstallationBehavior.CanRequestUserInput) { return $false }
    $kind = Get-WmUpdateKind $Update
    return ($script:WmUpdateWanted -contains $kind) -or ($Drivers -and $kind -eq 'driver')
}

# An update as the inventory and the logs show it: its KB (or ''), title, kind, size, whether Windows offers it as
# optional, and whether wmanager installs it.
function ConvertTo-WmUpdateInfo {
    param([Parameter(Mandatory = $true)]$Update, [switch]$Drivers)
    $kb = @($Update.KBArticleIDs | ForEach-Object { [string]$_ } | Where-Object { $_ }) | Select-Object -First 1
    # Its size, as Windows gives it: the most it may download, which for a cumulative update counts every way of
    # getting it (tens of GB, tried 2026-12-02): past 4 GB, unknown rather than that
    $size = $null
    if ($Update.MaxDownloadSize -and [double]$Update.MaxDownloadSize -le 4GB) { $size = [math]::Round([double]$Update.MaxDownloadSize / 1MB, 1) }
    $title = [string]$Update.Title
    if ($title.Length -gt 250) { $title = $title.Substring(0, 250) }
    return [ordered]@{
        kb       = $(if ($kb) { 'KB' + $kb } else { '' })
        title    = $title
        kind     = Get-WmUpdateKind $Update
        size_mb  = $size
        optional = [bool]$Update.BrowseOnly
        wanted   = [bool](Test-WmUpdateWanted $Update -Drivers:$Drivers)
    }
}

# The updates Windows found and hasn't installed, software and drivers, not hidden. -Online: a search of Windows
# Update's own now (minutes, the network); without, the last search Windows made, as it left it (at once).
function Find-WmUpdates {
    param([switch]$Online)
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $searcher.Online = [bool]$Online
    $result = $searcher.Search('IsInstalled=0 and IsHidden=0')
    return @($result.Updates)
}

# When Windows Update last searched successfully (UTC, as the inventory writes times), or $null.
function Get-WmUpdateLastSearch {
    $when = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastSearchSuccessDate
    if (-not $when -or ([datetime]$when).Year -lt 2000) { return $null }
    return ([datetime]$when).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

# Whether the time is in the window (its days in English, start and end HH:mm in local time; an end not after the
# start is the next day's), as the agent tells it (agent/internal/agent/window.go): an occurrence that started that
# day, or the day before and goes past midnight.
function Test-WmInWindow {
    param($Window, [datetime]$At = (Get-Date))   # no window: not in one
    if (-not $Window -or -not $Window.start -or -not $Window.end) { return $false }
    $start = [datetime]::ParseExact([string]$Window.start, 'HH:mm', [Globalization.CultureInfo]::InvariantCulture).TimeOfDay
    $end = [datetime]::ParseExact([string]$Window.end, 'HH:mm', [Globalization.CultureInfo]::InvariantCulture).TimeOfDay
    $days = @($Window.days | ForEach-Object { [string]$_ })
    foreach ($back in 0, 1) {
        $day = $At.Date.AddDays(-$back)
        if ($days -notcontains $day.DayOfWeek.ToString()) { continue }
        $from = $day + $start
        $to = $day + $end
        if ($to -le $from) { $to = $to.AddDays(1) }
        if ($At -ge $from -and $At -lt $to) { return $true }
    }
    return $false
}

# An empty collection of updates for the downloader and the installer (its own function, so tests give another).
# Not enumerated on its way out: PowerShell would unroll an empty collection to nothing (tried 2026-12-02).
function New-WmUpdateCollection { Write-Output -NoEnumerate (New-Object -ComObject Microsoft.Update.UpdateColl) }

# Searches Windows Update now and installs what wmanager installs (Test-WmUpdateWanted; -Drivers: drivers too):
# their licences accepted, downloaded, installed. What happened: how many it found to install, the titles installed
# and failed, and whether Windows needs a restart for them. -Session: Windows Update's session (tests give another).
# With -Window, checked again once downloaded: a window gone by while they downloaded leaves them, downloaded, for the
# next (Later); an install begun goes on to its end (Windows' own isn't cut short).
function Install-WmWindowsUpdates {
    param([switch]$Drivers, $Window = $null, $Session = $null)
    if (-not $Session) { $Session = New-Object -ComObject Microsoft.Update.Session }
    $searcher = $Session.CreateUpdateSearcher()
    $searcher.Online = $true
    $found = @($searcher.Search('IsInstalled=0 and IsHidden=0').Updates | Where-Object { Test-WmUpdateWanted $_ -Drivers:$Drivers })
    return Install-WmUpdateList -Session $Session -Found $found -Window $Window
}

# The updates found, their licences accepted, downloaded and installed (Install-WmWindowsUpdates,
# Install-WmDeviceFirmware): how many, the titles installed and failed, whether Windows needs a restart for them.
# With -Window, checked again once downloaded: a window gone by leaves them downloaded for the next (Later).
function Install-WmUpdateList {
    param([Parameter(Mandatory = $true)]$Session, [object[]]$Found = @(), $Window = $null)
    $found = @($Found)
    $out = [pscustomobject]@{ Found = $found.Count; Installed = @(); Failed = @(); RebootRequired = $false; Later = $false }
    if ($found.Count -eq 0) { return $out }
    $coll = New-WmUpdateCollection
    foreach ($u in $found) {
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        [void]$coll.Add($u)
    }
    $downloader = $Session.CreateUpdateDownloader()
    $downloader.Updates = $coll
    [void]$downloader.Download()
    $ready = New-WmUpdateCollection
    $notDownloaded = @()
    foreach ($u in $found) {
        if ($u.IsDownloaded) { [void]$ready.Add($u) } else { $notDownloaded += [string]$u.Title }
    }
    $out.Failed = $notDownloaded
    if ($ready.Count -eq 0) { return $out }
    if ($Window -and -not (Test-WmInWindow -Window $Window)) {
        $out.Later = $true
        return $out
    }
    $installer = $Session.CreateUpdateInstaller()
    $installer.Updates = $ready
    $result = $installer.Install()
    for ($i = 0; $i -lt $ready.Count; $i++) {
        $title = [string]$ready.Item($i).Title
        # 2 succeeded, 3 succeeded with errors; 4 failed, 5 aborted
        if (@(2, 3) -contains [int]$result.GetUpdateResult($i).ResultCode) { $out.Installed += $title } else { $out.Failed += $title }
    }
    $out.RebootRequired = [bool]$result.RebootRequired
    return $out
}

# The UEFI firmware resources Windows lists (its ESRT, HKLM\HARDWARE\UEFI\ESRT\{GUID}): each one's GUID, lowercase,
# and type (1 the system's firmware, its BIOS; 2 a device's; 0 not known; 3 a UEFI driver).
function Get-WmFirmwareResources {
    $out = @{}
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\HARDWARE\UEFI\ESRT' -ErrorAction SilentlyContinue)) {
        $type = (Get-ItemProperty -LiteralPath $k.PSPath -Name Type -ErrorAction SilentlyContinue).Type
        if ($null -ne $type) { $out[$k.PSChildName.Trim('{', '}').ToLowerInvariant()] = [int]$type }
    }
    return $out
}

# Whether an update is a device's firmware (a dock's, a disk's, a controller's), installed with a BIOS update from the
# computer's maker (v1.4, part 33d-2b, decided 2026-12-22: only with it): of the kind firmware, not asking for input,
# optional ones too (the signed job asks for them); a UEFI capsule (its hardware id UEFI\RES_{GUID}) only of a
# resource the ESRT lists as a device's: never the system's (its BIOS, the maker's own installed instead: two of the
# system's firmware not staged together) nor one not listed. Never one without a hardware id, another UEFI id, nor
# one naming the platform's own (a BIOS, the system's firmware, Intel's Management Engine, ME or CSME, the embedded
# controller, EC, the TPM), which a maker's BIOS package may bring too.
function Test-WmDeviceFirmware {
    param([Parameter(Mandatory = $true)]$Update, [hashtable]$Resources = @{})
    if ($Update.InstallationBehavior.CanRequestUserInput -or (Get-WmUpdateKind $Update) -ne 'firmware') { return $false }
    $id = "$($Update.DriverHardwareID)".Trim()
    $name = "$($Update.Title) $($Update.DriverModel)"
    if (-not $id -or $name -match '\b(BIOS|System Firmware|Management Engine|Embedded Controller|TPM)\b' -or
        $name -cmatch '\b(CSME|ME|EC)\b') { return $false }   # the short ones as written, not "me", "ec"
    if ($id -match '^UEFI\\RES_\{([0-9a-f-]{36})\}') { return $Resources[$Matches[1].ToLowerInvariant()] -eq 2 }
    return $id -notmatch '^UEFI\\'
}

# Windows Update's device firmware (Test-WmDeviceFirmware) searched for online, downloaded and installed, as
# Install-WmWindowsUpdates does. -Session and -Resources: tests give others.
function Install-WmDeviceFirmware {
    param($Session = $null, $Resources = $null)
    if ($null -eq $Resources) { $Resources = Get-WmFirmwareResources }
    if (-not $Session) { $Session = New-Object -ComObject Microsoft.Update.Session }
    $searcher = $Session.CreateUpdateSearcher()
    $searcher.Online = $true
    $found = @($searcher.Search('IsInstalled=0 and IsHidden=0').Updates | Where-Object { Test-WmDeviceFirmware $_ -Resources $Resources })
    return Install-WmUpdateList -Session $Session -Found $found
}

# The scheduled update's step (v1.1, requirement 15): Windows' updates installed when the state says so, in the
# computer's maintenance window only (the scheduled update also runs at a start after a window missed, at a sign-in,
# or from the panel's update-now: not then); a restart they need flagged for the agent, which restarts in the window
# after its notice.
function Invoke-WmWindowsUpdates {
    param([Parameter(Mandatory = $true)][hashtable]$Config, [datetime]$At = (Get-Date))
    if (-not (Get-WmSetting $Config 'InstallWindowsUpdates' $false)) { return }
    if (-not (Test-WmInWindow -Window (Get-WmSetting $Config 'MaintenanceWindow' $null) -At $At)) {
        Write-WmLog -Key 'update.windows_updates_later'
        return
    }
    $window = Get-WmSetting $Config 'MaintenanceWindow' $null
    $r = Install-WmWindowsUpdates -Drivers:([bool](Get-WmSetting $Config 'WindowsUpdateDrivers' $false)) -Window $window
    if ($r.Found -eq 0) {
        Write-WmLog -Key 'update.windows_updates_none'
        return
    }
    if (@($r.Installed).Count) { Write-WmLog -Key 'update.windows_updates_installed' -Arguments @(@($r.Installed).Count, (@($r.Installed) -join '; ')) }
    if (@($r.Failed).Count) { Write-WmLog -Key 'update.windows_updates_failed' -Arguments @(@($r.Failed).Count, (@($r.Failed) -join '; ')) -Level error }
    if ($r.Later) { Write-WmLog -Key 'update.windows_updates_later' }
    if ($r.RebootRequired) { $script:WmWindowsNeedsReboot = $true }
}

# Whether the computer's maintenance installs drivers too (the inventory's "wanted"): the agent's settings the last
# scheduled update kept (lib\Common.ps1, Use-WmAgentConfig); none or unreadable: no.
function Test-WmUpdateDriversOn {
    try {
        $m = ([IO.File]::ReadAllText($script:WmAgentSettingsFile) | ConvertFrom-Json).wm_maintenance
        return [bool]($m -and $m.install_updates -and $m.update_drivers)
    } catch { return $false }
}
