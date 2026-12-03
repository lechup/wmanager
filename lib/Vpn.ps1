# Windows' own VPN connections for every user (v1.1, requirement 40): the library's `vpn-windows` item's settings
# checked, the connection added or updated (Add-VpnConnection / Set-VpnConnection -AllUserConnection) with its routes.
# The item (library/scripts/vpn-windows.ps1) dot-sources this from %ProgramData%\wmanager\lib, so its functions are
# kept as they are for the items' copies of older revisions.
# Compatible with Windows PowerShell 5.1.

. (Join-Path $PSScriptRoot 'Profiles.ps1')

$script:WmVpnAuth = @{ 'IKEv2' = @('EAP', 'MachineCertificate'); 'SSTP' = @('EAP', 'MSChapv2'); 'L2TP' = @('EAP', 'MSChapv2') }

# The routes of a setting: networks as address/length, separated by ; , or spaces, each once.
function Get-WmVpnRoutes {
    param([AllowEmptyString()][string]$Routes)
    return @(([string]$Routes) -split '[;,\s]+' | Where-Object { $_ } | Select-Object -Unique)
}

# Whether a route is a network Windows takes: an IPv4 or IPv6 address and a length that fits it.
function Test-WmVpnRoute {
    param([string]$Route)
    $address, $length = $Route.Split('/')
    $ip = $null
    if (-not $length -or $length -notmatch '^(0|[1-9]\d{0,2})$' -or -not [System.Net.IPAddress]::TryParse($address, [ref]$ip)) { return $false }
    if ($ip.AddressFamily -eq 'InterNetwork') { return ($address -match '^\d{1,3}(\.\d{1,3}){3}$' -and [int]$length -le 32) }
    return ([int]$length -le 128)
}

# What is wrong with the settings ('' none).
function Test-WmVpnSettings {
    param([string]$Name, [string]$Server, [string]$Protocol, [string]$Authentication, [string]$Psk, [string]$Routes,
          [string]$DnsSuffix)
    # Windows takes a file's name (tried: "A|B" refused)
    if (-not $Name -or $Name.Length -gt 64 -or $Name -match '[\\/:*?"<>|\x00-\x1F]' -or $Name -ne $Name.Trim() -or $Name.StartsWith('.')) {
        return "the connection's name must be 1 to 64 characters, none of \ / : * ? `" < > |, no control character, no spaces at its ends, no dot first"
    }
    $ip = $null
    if ($Server -notmatch '^[A-Za-z0-9.-]{1,253}$' -and -not [System.Net.IPAddress]::TryParse($Server, [ref]$ip)) { return "the server's address must be a host name or an IP address (no port)" }
    if (-not $script:WmVpnAuth.ContainsKey([string]$Protocol)) { return 'Protocol must be IKEv2, SSTP or L2TP' }
    if ($script:WmVpnAuth[$Protocol] -cnotcontains $Authentication) { return "Authentication with $Protocol must be one of: $($script:WmVpnAuth[$Protocol] -join ', ')" }
    if ($Protocol -eq 'L2TP' -and -not $Psk) { return 'L2TP needs its pre-shared key (PskSecret)' }
    foreach ($r in (Get-WmVpnRoutes $Routes)) {
        if (-not (Test-WmVpnRoute $r)) { return "a route must be a network as 10.0.0.0/8: $r" }
    }
    if ($DnsSuffix -and $DnsSuffix -notmatch '^[A-Za-z0-9.-]{1,253}$') { return 'DnsSuffix must be a DNS name' }
    return ''
}

# Adds the connection for every user, or updates the one of that name, and makes its routes those given.
function Set-WmVpnConnection {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Server,
          [Parameter(Mandatory = $true)][string]$Protocol, [Parameter(Mandatory = $true)][string]$Authentication,
          [string]$Psk = '', [switch]$SplitTunneling, [string]$Routes = '', [string]$DnsSuffix = '', [switch]$Remember)
    $tunnel = @{ 'IKEv2' = 'Ikev2'; 'SSTP' = 'Sstp'; 'L2TP' = 'L2tp' }[$Protocol]
    $p = @{ Name = $Name; ServerAddress = $Server; TunnelType = $tunnel; AuthenticationMethod = $Authentication
            EncryptionLevel = 'Required'; AllUserConnection = $true; SplitTunneling = [bool]$SplitTunneling
            RememberCredential = [bool]$Remember; Force = $true; ErrorAction = 'Stop' }
    if ($Protocol -eq 'L2TP') { $p.L2tpPsk = $Psk }
    if (Get-VpnConnection -AllUserConnection -Name $Name -ErrorAction SilentlyContinue) {
        $p.DnsSuffix = $DnsSuffix   # '' too: a suffix taken off the settings goes from the connection
        Set-VpnConnection @p
    } else {
        if ($DnsSuffix) { $p.DnsSuffix = $DnsSuffix }
        Add-VpnConnection @p
    }
    $want = @(Get-WmVpnRoutes $Routes)
    $have = @(foreach ($r in @((Get-VpnConnection -AllUserConnection -Name $Name -ErrorAction Stop).Routes)) {
        if ($r) { [string]$r.DestinationPrefix }   # none: no route, not one empty one
    })
    foreach ($r in @($have | Where-Object { $want -notcontains $_ })) {
        Remove-VpnConnectionRoute -ConnectionName $Name -DestinationPrefix $r -AllUserConnection -ErrorAction Stop
    }
    foreach ($r in @($want | Where-Object { $have -notcontains $_ })) {
        Add-VpnConnectionRoute -ConnectionName $Name -DestinationPrefix $r -AllUserConnection -ErrorAction Stop
    }
}
