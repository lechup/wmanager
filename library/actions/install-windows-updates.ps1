# wmanager library: install-windows-updates, revision 1
# Windows' updates installed now, as the maintenance window installs them: security, critical, rollups, definitions
# and plain updates (drivers too when asked); a restart they need comes in the computer's window, after its notice.
# Action approved in advance: started from the panel without a key, within the bounds the state signs.
# wmanager-action-param: drivers no yes
# wmanager-action-per-hour: 1
# wmanager-action-limit: 14400
$ErrorActionPreference = 'Stop'
. (Join-Path $env:ProgramData 'wmanager\lib\WindowsUpdate.ps1')
Write-Output 'Searching Windows Update...'
$r = Install-WmWindowsUpdates -Drivers:($env:WMANAGER_PARAM_DRIVERS -eq 'yes')
if ($r.Found -eq 0) {
    Write-Output 'No update to install.'
    exit 0
}
foreach ($t in @($r.Installed)) { Write-Output "Installed: $t" }
foreach ($t in @($r.Failed)) { Write-Output "Not installed: $t" }
if ($r.RebootRequired) {
    # The payload's flag, its value Restart: the agent restarts the computer in its window, after the notice
    $lm = [Microsoft.Win32.Registry]::LocalMachine
    $lm.CreateSubKey('SOFTWARE\wmanager').Close()
    $k = $lm.CreateSubKey('SOFTWARE\wmanager\RebootRequired', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                          [Microsoft.Win32.RegistryOptions]::Volatile)
    try {
        $k.SetValue('Since', (Get-Date).ToString('o'))
        $k.SetValue('Restart', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
    } finally { $k.Close() }
    Write-Output 'A restart is needed: it comes in the maintenance window, after its notice.'
}
if (@($r.Failed).Count) { exit 1 }
