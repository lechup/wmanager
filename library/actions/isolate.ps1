# wmanager library: isolate, revision 1
# Cuts the computer off the network when an infection is suspected: only the wmanager server (for wmanager-agent), DNS, DHCP and the company's RustDesk server (the state's settings: rustdesk_server) are let through.
# Action approved in advance: started from the panel without a key. The action release lifts it; so does `wmanager-agent isolation off`, run by an administrator at the computer. Nothing lifts it by itself.
# wmanager-action-per-hour: 4
# wmanager-action-limit: 300
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
$lib = Join-Path $root 'lib\Isolation.ps1'
if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) { Write-Output 'The payload on this computer is too old to isolate it (no lib\Isolation.ps1): update it first.'; exit 3 }
. $lib
# The server and the RustDesk server as the verified state names them: a request can't change them
$view = Get-WmAgentView
Enable-WmIsolation -Server $view.Server -RustDesk ([string]$view.Settings.rustdesk_server) -AgentExe $script:WmAgentExe
# The inventory read again now, its isolation in it (the server takes one an hour: a refresh soon after is kept later)
try { . (Join-Path $root 'lib\Inventory.ps1'); Initialize-WmLanguage -Lang 'en'; $null = Invoke-WmInventory -Hours 0 } catch { Write-Output "The inventory isn't read again now: $($_.Exception.Message)" }
