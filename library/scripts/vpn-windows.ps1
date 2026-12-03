# wmanager library: vpn-windows, revision 1
# VPN: Windows' own VPN connection for every user (IKEv2, SSTP or L2TP), removed when the item goes.
#
# Group script: wmanager runs it as SYSTEM once, and again whenever this file changes or the value of a secret it
# names does. It adds the connection for all users (Add-VpnConnection -AllUserConnection), or updates the one of that
# name, with its routes; a person connects from the network icon with their login (EAP, MSChapv2; Windows keeps it
# with RememberCredential), or the computer with its certificate (MachineCertificate with IKEv2, issued otherwise).
# L2TP's pre-shared key comes from the company's secrets: its name in PskSecret and in a wmanager-secrets line (add
# "# wmanager-secrets: <its name>" under this header; the panel's VPN page writes it). The connection is recorded:
# removing this item from the group, or the computer from the group, removes it at the next run (one in use stays
# until it is disconnected); a new name removes the one before. Needs the payload of v1.1 (lib\Vpn.ps1).
$ErrorActionPreference = 'Stop'

# --- Settings -----------------------------------------------------------------------------------------------
$Name                = 'Office VPN'         # the connection's name, as Windows lists it
$Server              = 'vpn.example.com'    # the server's address (a host name or an IP address)
$Protocol            = 'IKEv2'              # IKEv2, SSTP or L2TP
$Authentication      = 'EAP'                # EAP (the person's login), MachineCertificate (IKEv2) or MSChapv2
$PskSecret           = ''                   # L2TP: the pre-shared key's secret, named in a wmanager-secrets line
$SplitTunneling      = $false               # $true: only the Routes through the VPN, the rest as before
$Routes              = ''                   # the company's networks, ';' between them (e.g. 10.0.0.0/8;192.168.1.0/24)
$DnsSuffix           = ''                   # the company's DNS suffix (e.g. corp.example.com)
$RememberCredential  = $true                # $true: Windows keeps the person's login after the first connection
# ------------------------------------------------------------------------------------------------------------

$lib = Join-Path $env:ProgramData 'wmanager\lib'
. (Join-Path $lib 'Common.ps1')
. (Join-Path $lib 'Vpn.ps1')

# Recorded by its script, a group script's (lib\Profiles.ps1): not one of a job, a sign-in or another kind
if ([string]$env:WMANAGER_SCRIPT -notmatch '^groups/[^/]+/scripts/[^/]+$') { throw 'the vpn-windows item runs as a group script (in its scripts folder)' }
$psk = ''
if ($Protocol -eq 'L2TP') {
    if (-not $PskSecret) { throw 'L2TP needs PskSecret' }
    $psk = [Environment]::GetEnvironmentVariable('WMANAGER_SECRET_' + $PskSecret.ToUpperInvariant())
    if (-not $psk) { throw "the secret $PskSecret isn't given to this script: name it in a wmanager-secrets line" }
}
$problem = Test-WmVpnSettings -Name $Name -Server $Server -Protocol $Protocol -Authentication $Authentication -Psk $psk `
                              -Routes $Routes -DnsSuffix $DnsSuffix
if ($problem) { throw $problem }

# Recorded first (never a connection without its record); a failure over one of that name not wmanager's lets go of it
Set-WmProfile -Kind vpn -Name $Name -Source $env:WMANAGER_SCRIPT -Make {
    Set-WmVpnConnection -Name $Name -Server $Server -Protocol $Protocol -Authentication $Authentication -Psk $psk `
                        -SplitTunneling:$SplitTunneling -Routes $Routes -DnsSuffix $DnsSuffix -Remember:$RememberCredential
}
Sync-WmProfiles -Kind vpn -Source $env:WMANAGER_SCRIPT -Keep @($Name)
Write-Output "The VPN connection $Name ($Protocol, $Server) is set for every user."
exit 0
