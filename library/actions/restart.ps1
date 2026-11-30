# wmanager library: restart, revision 1
# Restarts the computer after a delay in minutes, telling the person signed in (in Windows' language) so they can save their work.
# Action approved in advance: started from the panel without a key, within the bounds the state signs.
# wmanager-action-param: delay 0 240
# wmanager-action-per-hour: 2
# wmanager-action-limit: 120
$ErrorActionPreference = 'Stop'
if ($env:WMANAGER_PARAM_DELAY -notmatch '^[0-9]+$') { Write-Output 'No delay given: not restarted.'; exit 2 }
$delay = [int]$env:WMANAGER_PARAM_DELAY
$root = Join-Path $env:ProgramData 'wmanager'
. (Join-Path $root 'lib\Common.ps1')
Initialize-WmLanguage
$message = Get-WmText -Key 'action.restart_message' -Arguments @($delay)
if ($message -like '`[action.*') { $message = "wmanager: this computer restarts in $delay minutes. Save your work." }   # a payload without the text
# /f: programs left open don't hold it back (with a delay, the person signed in has it to save their work)
& shutdown.exe /r /f /t ($delay * 60) /d p:4:1 /c $message
if ($LASTEXITCODE -eq 1190) { Write-Output 'A restart or shutdown is already pending: this one is not added.'; exit 1190 }
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Output "Restarting in $delay minutes."
