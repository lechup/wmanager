# wmanager library: bios-password-new, revision 1
# Changes the computer's own BIOS password after one was shown (v1.4): a new one, given to the server first, then set in the BIOS.
# A single job, signed in wmanager-sign; the panel prepares it right after a BIOS password is shown (decided 2026-12-19). Runs as SYSTEM. Until the server holds the new one nothing is set (tried for 3 minutes); the BIOS refusing the current one, the hourly job bios-password tries the others, one wrong try a run and two a start of the computer, and finishes the change. It says the passwords' ids, never a password.
$ErrorActionPreference = 'Stop'
$lib = Join-Path $env:ProgramData 'wmanager\lib'
if (-not (Test-Path -LiteralPath (Join-Path $lib 'BiosPassword.ps1') -PathType Leaf)) { Write-Output 'The payload on this computer is too old to change its BIOS password (no lib\BiosPassword.ps1): update it first.'; exit 3 }
. (Join-Path $lib 'WakeOnLan.ps1')
. (Join-Path $lib 'BiosPassword.ps1')
for ($try = 1; ; $try++) {
    $out = @(Invoke-WmBiosPasswordItem -Fresh)   # its lines, then its exit code
    if ([int]$out[-1] -ne 75 -or $try -ge 4 -or ($out -join "`n") -notmatch 'doesn''t hold the computer''s new BIOS password') { break }
    Start-Sleep -Seconds 60
}
$out | Select-Object -SkipLast 1
exit [int]$out[-1]
