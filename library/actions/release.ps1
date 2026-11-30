# wmanager library: release, revision 1
# Lifts the isolation the action isolate made: the firewall is put back as it was before.
# Action approved in advance: started from the panel without a key.
# wmanager-action-per-hour: 4
# wmanager-action-limit: 300
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
$lib = Join-Path $root 'lib\Isolation.ps1'
if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) { Write-Output 'Not isolated: the payload on this computer has no lib\Isolation.ps1.'; exit 0 }
. $lib
Disable-WmIsolation
# The inventory read again now, its isolation in it (the server takes one an hour: a refresh soon after is kept later)
try { . (Join-Path $root 'lib\Inventory.ps1'); Initialize-WmLanguage -Lang 'en'; $null = Invoke-WmInventory -Hours 0 } catch { Write-Output "The inventory isn't read again now: $($_.Exception.Message)" }
