# wmanager library: release, revision 1
# Lifts the isolation the action isolate made: the firewall is put back as it was before (wmanager-agent isolation off, built into the agent).
# Action approved in advance: started from the panel without a key.
# wmanager-action-per-hour: 4
# wmanager-action-limit: 900
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
& $script:WmAgentExe isolation off -lang en
exit $LASTEXITCODE
