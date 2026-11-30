# wmanager library: restart, revision 1
# Restarts the computer after a delay in minutes, telling the person signed in so they can save their work.
# Action approved in advance: started from the panel without a key, within the bounds the state signs.
# wmanager-action-param: delay 0 240
# wmanager-action-per-hour: 2
# wmanager-action-limit: 120
$ErrorActionPreference = 'Stop'
$delay = [int]$env:WMANAGER_PARAM_DELAY
& shutdown.exe /r /t ($delay * 60) /d p:4:1 /c "wmanager: this computer restarts in $delay minutes. Save your work."
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Output "Restarting in $delay minutes."
