# wmanager library: bios-password, revision 1
# BIOS password: each computer gets one of its own, made by wmanager and held by the server, which only the company's administrators see.
#
# Job, hourly: wmanager runs it as SYSTEM each hour (the jobs/hourly folder; decided 2026-12-20). A company's secret
# can be read by an administrator of any computer of its groups, so each computer gets a password of its own (v1.4,
# part 33c; decided 2026-12-19): the agent makes it (12 lowercase letters typed alike on QWERTY, QWERTZ and AZERTY)
# and sends it to the server before it is set; the BIOS gets it through its maker's WMI interface (Dell, Lenovo, HP;
# no maker's tool). Each hour the job asks the agent whether a change waits (a computer without one, the job
# bios-password-new not finished, a password given to the computer later, its disk restored, a BIOS updated) and
# finishes it; with none it does nothing. Until the server holds the new one nothing is set. The BIOS's password
# before (none, the company's below, one wmanager set) is changed to it; a password the BIOS refuses is tried once, the
# next one at the next run, at most two wrong tries a start of the computer (the makers' BIOSes lock after a few). A
# Lenovo's first supervisor password can't be set through its interface: a person sets the company's temporary one
# (its secret named in BiosPasswordSecret and in a "# wmanager-secrets:" line under this header) by hand in the BIOS's
# setup, and the job then changes it. Another maker's BIOS, or an older one without the interface, is left. It says
# what it did or why it can't once, not each hour (a failure is an error in the log and Loki once, until it changes);
# the panel shows which passwords the server holds and why the job can't set one. Only the company's administrators
# see a password, each showing in the audit log, after which the panel prepares the job bios-password-new. Removing
# the job leaves the password in the BIOS: the agent keeps it, and the items and jobs that set the BIOS use it. Needs
# the payload of v1.4 (lib\BiosPassword.ps1).
$ErrorActionPreference = 'Stop'

# --- Settings -----------------------------------------------------------------------------------------------
$BiosPasswordSecret = ''            # the company's BIOS password's secret (a BIOS that has it; a Lenovo's first, set by hand), named in a wmanager-secrets line
# ------------------------------------------------------------------------------------------------------------

$lib = Join-Path $env:ProgramData 'wmanager\lib'
if (-not (Test-Path -LiteralPath (Join-Path $lib 'BiosPassword.ps1') -PathType Leaf)) {
    Write-Output 'The payload on this computer is too old for the computer''s own BIOS password (no lib\BiosPassword.ps1): nothing done until its update.'
    exit 0
}
. (Join-Path $lib 'WakeOnLan.ps1')
. (Join-Path $lib 'BiosPassword.ps1')

if ([string]$env:WMANAGER_SCRIPT -notmatch '^groups/[^/]+/jobs/[^/]+/[^/]+$') { throw 'the bios-password item runs as a group job (in its jobs\hourly folder)' }
$secret = ''
if ($BiosPasswordSecret) {
    $secret = [Environment]::GetEnvironmentVariable('WMANAGER_SECRET_' + $BiosPasswordSecret.ToUpperInvariant())
    if (-not $secret) { throw "the secret $BiosPasswordSecret isn't given to this job: name it in a wmanager-secrets line" }
}
$out = @(Invoke-WmBiosPasswordItem -Quiet -SecretName $BiosPasswordSecret -Secret $secret)   # its lines when not the last run's, then its exit code
$lines = @($out | Select-Object -SkipLast 1)
$lines
# Not now (75) isn't the job's failure; a failure is one once, the runs saying the same after it quiet
if ($lines.Count -eq 0 -or [int]$out[-1] -eq 75) { exit 0 }
exit [int]$out[-1]
