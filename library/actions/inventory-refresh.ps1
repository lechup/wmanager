# wmanager library: inventory-refresh, revision 1
# The inventory read now and given to the server, without waiting for the day's.
# Action approved in advance: started from the panel without a key, within the bounds the state signs.
# wmanager-action-per-hour: 4
# wmanager-action-limit: 600
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
. (Join-Path $root 'lib\Inventory.ps1')
Initialize-WmLanguage -Lang 'en'
if (Invoke-WmInventory -Hours 0) { Write-Output 'The inventory is read; the agent gives it to the server.' }
