# wmanager library: vpn-wireguard, revision 1
# VPN: a WireGuard tunnel to the company, as a service; each computer its own key, removed when the item goes.
#
# Group script: wmanager runs it as SYSTEM once, and again whenever this file changes or the value of a secret it
# names does. Each computer makes its own key once (it never leaves it); its agent gives the public key signed with
# the computer's own key, for an administrator to add on the server from wmanager-sign wireguard <company>, which
# checks the signature (the panel shows the key too, as the server says it), with the computer's address, which
# goes in Addresses here (NAME=address). A computer without an address in it makes its key and stops there (exit 1,
# its public key said). The tunnel is WireGuard's service (WireGuardTunnel$<name>), up from the computer's start:
# AllowedIPs are the networks through it. WireGuard itself is the package wireguard (add it to this group's list).
# A pre-shared key is a secret (its name in PresharedKeySecret and in a "# wmanager-secrets:" line under this header).
# The tunnel is recorded: removing this item from the group, or the computer from the group, removes it at the next
# run (the computer's key stays). Needs the payload of v1.1 (lib\WireGuard.ps1). The key is the tunnel name's: a new
# name is a new key on every computer. The first run may come before the daily update installs WireGuard (it is then
# tried again after 20 hours); the panel's actions update-now and inventory-refresh bring it and the public key at
# once. A computer is found in Addresses by its name in the state (as the panel lists it), else its Windows names.
# A tunnel of that name made otherwise (by hand in WireGuard's window) is left alone: the item refuses it.
$ErrorActionPreference = 'Stop'

# --- Settings -----------------------------------------------------------------------------------------------
$Name                = 'office'             # the tunnel's name: letters, digits and _ = + . - (at most 32)
$Addresses           = ''                   # each computer's address: PC-01=10.8.0.2/32; PC-02=10.8.0.3/32
$Dns                 = ''                   # DNS servers through the tunnel ('' none: the computer's own)
$PeerPublicKey       = ''                   # the server's public key (44 characters)
$Endpoint            = 'vpn.example.com:51820' # the server's address and port
$AllowedIPs          = '10.8.0.0/24'        # the networks through the tunnel (everything: 0.0.0.0/1, 128.0.0.0/1)
$PresharedKeySecret  = ''                   # an optional pre-shared key's secret, named in a wmanager-secrets line
$Keepalive           = 25                   # seconds between keepalives through a NAT (0: none)
# ------------------------------------------------------------------------------------------------------------

$lib = Join-Path $env:ProgramData 'wmanager\lib'
. (Join-Path $lib 'Common.ps1')
. (Join-Path $lib 'WireGuard.ps1')

if ([string]$env:WMANAGER_SCRIPT -notmatch '^groups/[^/]+/scripts/[^/]+$') { throw 'the vpn-wireguard item runs as a group script (in its scripts folder)' }
# Its name in the state (the panel's rows are by it), else its Windows name (cut to 15 characters) or its full one
$names = @([string]$env:WMANAGER_COMPUTER_NAME, $env:COMPUTERNAME, [System.Net.Dns]::GetHostName())
$computer, $address = $env:COMPUTERNAME, ''
foreach ($n in @($names | Where-Object { $_ })) {
    $address = Get-WmWireGuardAddress -Addresses $Addresses -Computer $n
    if ($address) { $computer = $n; break }
}
$problem = Test-WmWireGuardSettings -Name $Name -PeerPublicKey $PeerPublicKey -Endpoint $Endpoint -AllowedIPs $AllowedIPs -Dns $Dns `
                                    -Keepalive $Keepalive -Address $address
if ($problem) { throw $problem }
$psk = ''
if ($PresharedKeySecret) {
    $psk = [Environment]::GetEnvironmentVariable('WMANAGER_SECRET_' + $PresharedKeySecret.ToUpperInvariant())
    if ($psk -notmatch '^[A-Za-z0-9+/]{43}=$') { throw "the secret $PresharedKeySecret isn't given to this script as a WireGuard key: name it in a wmanager-secrets line" }
}
if (-not (Test-Path -LiteralPath $script:WmWireGuardExe -PathType Leaf)) { throw 'WireGuard is not installed: add the package wireguard to this group''s list' }

$public = Get-WmWireGuardKey -Name $Name
if (-not $address) {
    Write-Output "This computer's public key of the tunnel $Name is $public"
    throw "this computer ($computer) has no address in Addresses: add it there once the server knows its public key"
}
$private = (Get-Content -LiteralPath (Join-Path $script:WmWireGuardDir "$Name.key") -Raw).Trim()
# Recorded first (never a tunnel without its record); a failure over one of that name not wmanager's lets go of it
Set-WmProfile -Kind wireguard -Name $Name -Source $env:WMANAGER_SCRIPT -Make {
    Set-WmWireGuardTunnel -Name $Name -Config (New-WmWireGuardConfig -PrivateKey $private -Address $address -Dns $Dns -PeerPublicKey $PeerPublicKey `
                                                                      -PresharedKey $psk -Endpoint $Endpoint -AllowedIPs $AllowedIPs -Keepalive $Keepalive)
}
Sync-WmProfiles -Kind wireguard -Source $env:WMANAGER_SCRIPT -Keep @($Name)
Write-Output "The WireGuard tunnel $Name ($address to $Endpoint) is set; this computer's public key: $public"
exit 0
