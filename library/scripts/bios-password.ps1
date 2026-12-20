# wmanager library: bios-password, revision 1
# BIOS password: each computer gets one of its own, made by wmanager and held by the server, which only the company's administrators see.
#
# Group script: wmanager runs it as SYSTEM once, and again whenever this file changes or the value of a secret it
# names does (v1.4, part 33c; decided 2026-12-19). A company's secret can be read by an administrator of any computer
# of its groups, so each computer gets a password of its own: the agent makes it (12 lowercase letters typed alike on
# QWERTY, QWERTZ and AZERTY) and sends it to the server before it is set; the BIOS gets it through its maker's WMI
# interface (Dell, Lenovo, HP; no maker's tool). Until the server holds it nothing is set (exit 75: tried again at the
# next run). The BIOS's password before (none, the company's below, one wmanager set) is changed to it; a password
# the BIOS refuses is tried once a run, the next one at the next run (the makers' BIOSes lock after a few wrong
# tries). A Lenovo's first supervisor password can't be set through its interface: a person sets the company's
# temporary one (its secret named in BiosPasswordSecret and in a "# wmanager-secrets:" line under this header) by hand
# in the BIOS's setup, and the item then changes it (exit 75 until then). Another maker's BIOS, or an older one
# without the interface, is left. The panel shows which passwords the server holds and why the item can't set one;
# only the company's administrators see a password, each showing in the audit log, after which the panel prepares
# the job bios-password-new. Removing the item leaves the password in the BIOS: the agent keeps it, and the items and
# jobs that set the BIOS use it. Needs the payload of v1.4 (lib\BiosPassword.ps1).
$ErrorActionPreference = 'Stop'

# --- Settings -----------------------------------------------------------------------------------------------
$BiosPasswordSecret = ''            # the company's BIOS password's secret (a BIOS that has it; a Lenovo's first, set by hand), named in a wmanager-secrets line
# ------------------------------------------------------------------------------------------------------------

$lib = Join-Path $env:ProgramData 'wmanager\lib'
if (-not (Test-Path -LiteralPath (Join-Path $lib 'BiosPassword.ps1') -PathType Leaf)) {
    Write-Output 'The payload on this computer is too old for the computer''s own BIOS password (no lib\BiosPassword.ps1): tried again after its update.'
    exit 75
}
. (Join-Path $lib 'WakeOnLan.ps1')
. (Join-Path $lib 'BiosPassword.ps1')

if ([string]$env:WMANAGER_SCRIPT -notmatch '^groups/[^/]+/scripts/[^/]+$') { throw 'the bios-password item runs as a group script (in its scripts folder)' }
$secret = ''
if ($BiosPasswordSecret) {
    $secret = [Environment]::GetEnvironmentVariable('WMANAGER_SECRET_' + $BiosPasswordSecret.ToUpperInvariant())
    if (-not $secret) { throw "the secret $BiosPasswordSecret isn't given to this script: name it in a wmanager-secrets line" }
}
$out = @(Invoke-WmBiosPasswordItem -SecretName $BiosPasswordSecret -Secret $secret)   # its lines, then its exit code
$out | Select-Object -SkipLast 1
exit [int]$out[-1]
