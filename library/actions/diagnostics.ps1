# wmanager library: diagnostics, revision 1
# Collects a diagnostics bundle for the company's administrators: wmanager's logs, Windows' System and Application events of the last 7 days (errors and warnings), systeminfo, ipconfig /all, Defender's and Windows Update's state and the disks' free space. No secrets, no users' files.
# Action approved in advance: started from the panel without a key. The agent gives the bundle to the server (at most 50 MB), which keeps it 14 days for the company's administrators to download (decided 2026-11-30).
# wmanager-action-per-hour: 2
# wmanager-action-limit: 900
$ErrorActionPreference = 'Stop'
if (-not $env:WMANAGER_ACTION_FILE) { Write-Output 'The agent gives this run no file to leave (an agent too old, or a run not as SYSTEM): nothing collected.'; exit 2 }
$root = Join-Path $env:ProgramData 'wmanager'
$since = (Get-Date).AddDays(-7)
$work = Join-Path ([IO.Path]::GetDirectoryName($env:WMANAGER_ACTION_FILE)) ('diagnostics-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$problems = New-Object System.Collections.ArrayList
$parts = New-Object System.Collections.ArrayList

# A part of the bundle: what the block writes, into a text file; a part that fails is named in the manifest
function Add-Part {
    param([string]$Name, [scriptblock]$Do)
    try {
        & $Do | Out-File -LiteralPath (Join-Path $work $Name) -Encoding utf8 -Width 4096
        [void]$parts.Add($Name)
    } catch {
        [void]$problems.Add("${Name}: $($_.Exception.Message)")
    }
}

# A file copied as it is now, though another program writes it (the agent's log, a payload's run's): read shared
function Copy-Shared {
    param([string]$Path, [string]$To)
    $in = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $out = [IO.File]::Create((Join-Path $To ([IO.Path]::GetFileName($Path))))
        try { $in.CopyTo($out) } finally { $out.Dispose() }
    } finally { $in.Dispose() }
}

# Windows' events of a log: the last 7 days' errors and warnings (critical too), the newest 5000
function Get-Events {
    param([string]$Log)
    try {
        Get-WinEvent -FilterHashtable @{ LogName = $Log; Level = 1, 2, 3; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop |
            Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message | ConvertTo-Csv -NoTypeInformation
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        'No errors or warnings in the last 7 days.'
    }
}

try {
    # wmanager's logs (the payload's runs of the last 7 days, the agent's own), copied: they are open while they're written
    $logs = Join-Path $work 'wmanager-logs'
    New-Item -ItemType Directory -Path $logs | Out-Null
    $files = @(Get-ChildItem -LiteralPath (Join-Path $root 'logs') -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since } |
            ForEach-Object { $_.FullName })
    $files += @('agent.log', 'agent.log.1' | ForEach-Object { Join-Path $root "state\agent\$_" } | Where-Object { Test-Path -LiteralPath $_ })
    foreach ($f in $files) {
        try { Copy-Shared -Path $f -To $logs } catch { [void]$problems.Add("wmanager-logs\$([IO.Path]::GetFileName($f)): $($_.Exception.Message)") }
    }
    [void]$parts.Add('wmanager-logs')

    Add-Part 'events-system.csv' { Get-Events 'System' }
    Add-Part 'events-application.csv' { Get-Events 'Application' }
    Add-Part 'systeminfo.txt' { & "$env:SystemRoot\System32\systeminfo.exe" }
    Add-Part 'ipconfig.txt' { & "$env:SystemRoot\System32\ipconfig.exe" /all }
    Add-Part 'defender.txt' { Get-MpComputerStatus | Format-List * }
    Add-Part 'windows-update.txt' {
        'Services:'
        Get-Service -Name wuauserv, bits, usosvc -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize
        'A restart pending: ' + ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'))
        'Updates installed (newest first):'
        Get-HotFix | Sort-Object InstalledOn -Descending | Format-Table HotFixID, Description, InstalledOn -AutoSize
    }
    Add-Part 'disks.txt' {
        Get-Volume | Where-Object { $_.DriveLetter } | Sort-Object DriveLetter |
            Format-Table DriveLetter, FileSystemLabel, FileSystem, HealthStatus,
            @{ n = 'SizeGB'; e = { [math]::Round($_.Size / 1GB, 1) } }, @{ n = 'FreeGB'; e = { [math]::Round($_.SizeRemaining / 1GB, 1) } } -AutoSize
    }
    @(
        "wmanager diagnostics bundle of $env:COMPUTERNAME, made $((Get-Date).ToUniversalTime().ToString('u'))"
        "Parts: $($parts -join ', ')"
        $(if ($problems.Count) { "Not collected: $($problems -join '; ')" } else { 'Every part collected.' })
    ) | Out-File -LiteralPath (Join-Path $work 'manifest.txt') -Encoding utf8
    Compress-Archive -Path (Join-Path $work '*') -DestinationPath $env:WMANAGER_ACTION_FILE -CompressionLevel Optimal -Force
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
$size = (Get-Item -LiteralPath $env:WMANAGER_ACTION_FILE).Length
Write-Output ("Collected: {0} ({1:N1} MB)." -f ($parts -join ', '), ($size / 1MB))
if ($problems.Count) { Write-Output "Not collected: $($problems -join '; ')" }
