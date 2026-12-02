# Windows Update through its own API (the COM object Microsoft.Update.Session, no module to install; v1.1,
# requirement 15, docs/v1.1.md). The updates wmanager installs (decided 2026-12-02): security, critical, update
# rollups, definitions and the plain updates, not those Windows offers as optional (browse only), not drivers (unless
# the state includes them) and not new versions of Windows (feature upgrades: the staged rollouts', requirement 32).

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

# An update's kind, from its categories (one of $WmUpdateKinds' values, or 'other').
function Get-WmUpdateKind {
    param([Parameter(Mandatory = $true)]$Update)
    $ids = @(foreach ($c in @($Update.Categories)) { if ($c) { ([string]$c.CategoryID).ToLowerInvariant() } })
    foreach ($id in $script:WmUpdateKinds.Keys) {
        if ($ids -contains $id) { return $script:WmUpdateKinds[$id] }
    }
    return 'other'
}

# Whether wmanager installs the update: of a kind it installs, not optional (browse only), not one asking for the
# user's input or a licence not accepted.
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
