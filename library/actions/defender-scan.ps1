# wmanager library: defender-scan, revision 1
# A Microsoft Defender scan, quick or full, and the threats it found.
# Action approved in advance: started from the panel without a key, within the bounds the state signs.
# wmanager-action-param: type quick full
# wmanager-action-per-hour: 2
# wmanager-action-limit: 86400
$ErrorActionPreference = 'Stop'
$started = Get-Date
if ($env:WMANAGER_PARAM_TYPE -notin @('quick', 'full')) { Write-Output 'No scan type given: no scan.'; exit 2 }
$type = @{ quick = 'QuickScan'; full = 'FullScan' }[$env:WMANAGER_PARAM_TYPE]
Start-MpScan -ScanType $type
# Found now, or found before and seen again by this scan
$found = @(Get-MpThreatDetection -ErrorAction SilentlyContinue |
    Where-Object { $_.InitialDetectionTime -ge $started -or $_.LastThreatStatusChangeTime -ge $started })
Write-Output ("Scan done ({0}): {1} threat(s) found." -f $env:WMANAGER_PARAM_TYPE, $found.Count)
foreach ($d in $found) {
    $name = (Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.ThreatID -eq $d.ThreatID } | Select-Object -First 1).ThreatName
    Write-Output ("  {0}: {1}" -f $name, ($d.Resources -join ', '))
}
