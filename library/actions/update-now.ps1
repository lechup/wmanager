# wmanager library: update-now, revision 1
# The scheduled update started now: packages, Windows' settings and the management source.
# Action approved in advance: started from the panel without a key, within the bounds the state signs.
# wmanager-action-per-hour: 2
# wmanager-action-limit: 60
$ErrorActionPreference = 'Stop'
Start-ScheduledTask -TaskPath '\wmanager\' -TaskName 'wmanager-Update'
Write-Output 'The update is started (wmanager-Update): its log is the computer''s update log.'
