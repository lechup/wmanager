# wmanager library: vpn-openvpn, revision 1
# VPN: an OpenVPN configuration from the group's folder, run from the computer's start or listed for each person.
#
# Group script: wmanager runs it as SYSTEM once, and again whenever this file changes or the value of a secret it
# names does. It puts the group's .ovpn (its certificates and keys inline: files beside it aren't copied) where
# OpenVPN takes it: Mode auto, OpenVPN's service runs it from the computer's start, as SYSTEM, the file readable by
# SYSTEM and the administrators only, with an optional login from secrets (LoginUserSecret, LoginPasswordSecret,
# named in a "# wmanager-secrets:" line under this header); Mode user, OpenVPN GUI lists it for each person, who
# connects with their own login. OpenVPN itself is the package openvpn (add it to this group's list). The
# configuration is recorded: removing this item from the group, or the computer from the group, removes it at the
# next run; a new name removes the one before. Needs the payload of v1.1 (lib\OpenVpn.ps1).
$ErrorActionPreference = 'Stop'

# --- Settings -----------------------------------------------------------------------------------------------
$Name                = 'office'             # the configuration's name: letters, digits and _ . - (at most 32)
$ConfigFile          = 'office.ovpn'        # the .ovpn in this group's folder (wmanager-sign add-file or the editor)
$Mode                = 'auto'               # auto: run from the computer's start; user: listed in OpenVPN GUI
$LoginUserSecret     = ''                   # auto: an optional login's user secret, named in a wmanager-secrets line
$LoginPasswordSecret = ''                   # auto: its password's secret, named too
# ------------------------------------------------------------------------------------------------------------

$lib = Join-Path $env:ProgramData 'wmanager\lib'
. (Join-Path $lib 'Common.ps1')
. (Join-Path $lib 'OpenVpn.ps1')

if ([string]$env:WMANAGER_SCRIPT -notmatch '^groups/[^/]+/scripts/[^/]+$') { throw 'the vpn-openvpn item runs as a group script (in its scripts folder)' }
function Get-Secret {
    param([string]$Secret)
    if (-not $Secret) { return '' }
    $v = [Environment]::GetEnvironmentVariable('WMANAGER_SECRET_' + $Secret.ToUpperInvariant())
    if (-not $v) { throw "the secret $Secret isn't given to this script: name it in a wmanager-secrets line" }
    return $v
}
$user, $password = (Get-Secret $LoginUserSecret), (Get-Secret $LoginPasswordSecret)
if ($ConfigFile -match '[\\/]|^\.\.?$' -or -not $ConfigFile) { throw "ConfigFile must be a file's name in the group's folder" }
$path = Join-Path $env:WMANAGER_GROUP_DIR $ConfigFile
if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "$ConfigFile isn't in the group's folder" }
$config = [IO.File]::ReadAllText($path)
$problem = Test-WmOpenVpnSettings -Name $Name -Mode $Mode -Config $config -LoginUser $user -LoginPassword $password
if ($problem) { throw $problem }
if (-not (Test-Path -LiteralPath (Join-Path $script:WmOpenVpnRoot 'bin\openvpn.exe') -PathType Leaf)) { throw 'OpenVPN is not installed: add the package openvpn to this group''s list' }

# Recorded first (never a configuration without its record); a failure over one of that name not wmanager's lets go of it
Set-WmProfile -Kind openvpn -Name $Name -Source $env:WMANAGER_SCRIPT -Make {
    Set-WmOpenVpnConfig -Name $Name -Mode $Mode -Config $config -LoginUser $user -LoginPassword $password
}
Sync-WmProfiles -Kind openvpn -Source $env:WMANAGER_SCRIPT -Keep @($Name)
Write-Output "The OpenVPN configuration $Name is set ($Mode)."
exit 0
