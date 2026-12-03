# WireGuard tunnels (v1.1, requirement 40; decided 2026-12-02: the computer's own key): the computer makes its key
# once (state\wireguard\<name>.key, SYSTEM and the administrators only; it never leaves the computer), its public key
# next to it (<name>.pub) for the inventory, whence an administrator adds it on the server; the tunnel's address is
# the computer's in the item's list. The tunnel is WireGuard's own service (wireguard.exe /installtunnelservice), its
# file in the same private folder. The library's `vpn-wireguard` item dot-sources this from %ProgramData%\wmanager\lib.
# Compatible with Windows PowerShell 5.1.

. (Join-Path $PSScriptRoot 'Profiles.ps1')

$script:WmWireGuardDir = Join-Path $env:ProgramData 'wmanager\state\wireguard'
$script:WmProgramFiles = $env:ProgramFiles
if (-not $script:WmProgramFiles) { $script:WmProgramFiles = 'C:\Program Files' }   # none outside Windows (the tests)
$script:WmWireGuardExe = $script:WmProgramFiles + '\WireGuard\wireguard.exe'
$script:WmWgExe = $script:WmProgramFiles + '\WireGuard\wg.exe'

# The address(es) of this computer in a list "NAME=10.8.0.2/32; OTHER=10.8.0.3/32,fd00::3/128" ('' none).
function Get-WmWireGuardAddress {
    param([AllowEmptyString()][string]$Addresses, [Parameter(Mandatory = $true)][string]$Computer)
    foreach ($e in ([string]$Addresses -split ';')) {
        $name, $value = $e.Split('=', 2)
        if ($value -and $name.Trim() -ieq $Computer) { return (($value -split '[,\s]+' | Where-Object { $_ }) -join ', ') }
    }
    return ''
}

# Whether each of a list is a network as Windows and WireGuard take it (address/length).
function Test-WmWireGuardNetworks {
    param([AllowEmptyString()][string]$List)
    $items = @($List -split '[,;\s]+' | Where-Object { $_ })
    if ($items.Count -eq 0) { return $false }
    foreach ($n in $items) {
        $parts = $n.Split('/')
        $ip = $null
        if ($parts.Count -ne 2 -or $parts[1] -notmatch '^(0|[1-9]\d{0,2})$' -or -not [System.Net.IPAddress]::TryParse($parts[0], [ref]$ip)) { return $false }   # 00 isn't 0
        $address, $length = $parts
        if ($ip.AddressFamily -eq 'InterNetwork' -and ($address -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or [int]$length -gt 32)) { return $false }
        if ([int]$length -gt 128) { return $false }
    }
    return $true
}

# Whether a text is a WireGuard key: 32 bytes in canonical base64, as wg reads it (the last character before the "="
# carries no bit that isn't the key's); the form wmanager-agent, the server and wmanager-sign check too (agentproto).
function Test-WmWireGuardKey {
    param([AllowEmptyString()][AllowNull()][string]$Key)
    return $Key -cmatch '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\z'   # \z, not $: nor with a line end after it
}

# What is wrong with the settings ('' none): a name WireGuard takes, the server's key and address, the networks.
function Test-WmWireGuardSettings {
    param([string]$Name, [string]$PeerPublicKey, [string]$Endpoint, [string]$AllowedIPs, [string]$Dns, [int]$Keepalive,
          [string]$Address)
    if ($Name -cnotmatch '^[A-Za-z0-9_=+.-]{1,32}$') { return "the tunnel's name must be 1 to 32 of letters, digits and _ = + . -" }
    if (-not (Test-WmWireGuardKey $PeerPublicKey)) { return "the server's public key must be a WireGuard key (44 characters of base64)" }
    if ($Endpoint -notmatch '^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]{1,253}):\d{1,5}$' -or [int]($Endpoint -replace '^.*:', '') -notin 1..65535) { return "the server's address must be host:port" }
    if (-not (Test-WmWireGuardNetworks $AllowedIPs)) { return 'AllowedIPs must be networks as 10.8.0.0/24' }
    # A /0 turns WireGuard's kill switch on: nothing but the tunnel, wmanager's own connection blocked while it is down
    if (@($AllowedIPs -split '[,;\s]+' | Where-Object { $_ -match '/0$' }).Count) {
        return 'AllowedIPs with a /0 turns WireGuard''s kill switch on (wmanager and the LAN blocked while the tunnel is down): for everything use 0.0.0.0/1, 128.0.0.0/1'
    }
    foreach ($d in @($Dns -split '[,;\s]+' | Where-Object { $_ })) {   # servers, or search domains
        $ip = $null
        if (-not [System.Net.IPAddress]::TryParse($d, [ref]$ip) -and $d -notmatch '^[A-Za-z0-9.-]{1,253}$') { return "Dns must be IP addresses or search domains: $d" }
    }
    if ($Keepalive -lt 0 -or $Keepalive -gt 65535) { return 'Keepalive must be 0 to 65535 seconds' }
    if ($Address -and -not (Test-WmWireGuardNetworks $Address)) { return "this computer's address must be networks as 10.8.0.2/32: $Address" }
    return ''
}

# The computer's key of the tunnel: made once with wg.exe, kept private; its public key returned (and kept for the
# inventory).
function Get-WmWireGuardKey {
    param([Parameter(Mandatory = $true)][string]$Name)
    New-Item -ItemType Directory -Force -Path $script:WmWireGuardDir | Out-Null
    Set-WmExplicitAcl -Path $script:WmWireGuardDir   # lib\Common.ps1: SYSTEM and the administrators only, every time
    $key = Join-Path $script:WmWireGuardDir "$Name.key"
    if (-not (Test-Path -LiteralPath $key -PathType Leaf)) {
        $private = (& $script:WmWgExe genkey | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or -not (Test-WmWireGuardKey $private)) { throw 'wg.exe genkey made no key' }
        [IO.File]::WriteAllText($key, $private)
    }
    $public = (Get-Content -LiteralPath $key -Raw | & $script:WmWgExe pubkey | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not (Test-WmWireGuardKey $public)) { throw 'wg.exe pubkey gave no public key' }
    [IO.File]::WriteAllText((Join-Path $script:WmWireGuardDir "$Name.pub"), $public)
    return $public
}

# The tunnel's file: the computer's key and address, the server.
function New-WmWireGuardConfig {
    param([Parameter(Mandatory = $true)][string]$PrivateKey, [Parameter(Mandatory = $true)][string]$Address, [string]$Dns = '',
          [Parameter(Mandatory = $true)][string]$PeerPublicKey, [string]$PresharedKey = '',
          [Parameter(Mandatory = $true)][string]$Endpoint, [Parameter(Mandatory = $true)][string]$AllowedIPs, [int]$Keepalive = 0)
    $lines = @('[Interface]', "PrivateKey = $PrivateKey", "Address = $Address")
    $dnsList = @($Dns -split '[,;\s]+' | Where-Object { $_ })
    if ($dnsList.Count) { $lines += "DNS = $($dnsList -join ', ')" }
    $lines += @('', '[Peer]', "PublicKey = $PeerPublicKey")
    if ($PresharedKey) { $lines += "PresharedKey = $PresharedKey" }
    $lines += @("Endpoint = $Endpoint", "AllowedIPs = $((@($AllowedIPs -split '[,;\s]+' | Where-Object { $_ })) -join ', ')")
    if ($Keepalive -gt 0) { $lines += "PersistentKeepalive = $Keepalive" }
    return ($lines -join "`r`n") + "`r`n"
}

# Runs wireguard.exe (a program with windows: PowerShell wouldn't wait for it) and waits until the tunnel's service
# is there or gone, as asked; throws when it isn't so after 20 seconds.
function Invoke-WmWireGuard {
    param([Parameter(Mandatory = $true)][string[]]$Arguments, [Parameter(Mandatory = $true)][string]$Name, [switch]$Gone)
    $p = Start-Process -FilePath $script:WmWireGuardExe -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden
    for ($i = 0; $i -lt 40; $i++) {
        $there = [bool](Get-Service -Name "WireGuardTunnel`$$Name" -ErrorAction SilentlyContinue)
        if ($there -ne [bool]$Gone) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "wireguard.exe $($Arguments[0]) (exit $($p.ExitCode)): the tunnel's service is $(if ($Gone) { 'still there' } else { 'not there' })"
}

# The tunnel set: its file written (privately), its service installed, or restarted to read the file again.
# Whether a tunnel's service is there, and whether it runs wmanager's file of it (state\wireguard\<name>.conf): one
# made otherwise (by hand in WireGuard's window: its own .conf.dpapi) is never restarted nor removed by wmanager.
function Get-WmWireGuardService {
    param([Parameter(Mandatory = $true)][string]$Name)
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\WireGuardTunnel`$$Name")
    if (-not $key) { return [pscustomobject]@{ There = $false; Ours = $false } }
    try { $image = [string]$key.GetValue('ImagePath', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    finally { $key.Close() }
    $file = Join-Path $script:WmWireGuardDir "$Name.conf"
    return [pscustomobject]@{ There = $true; Ours = $image.IndexOf($file, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
}

function Set-WmWireGuardTunnel {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Config)
    $file = Join-Path $script:WmWireGuardDir "$Name.conf"
    $s = Get-WmWireGuardService -Name $Name
    if ($s.There -and -not $s.Ours) { throw "a WireGuard tunnel $Name is on this computer that wmanager didn't make: give the item another Name" }
    [IO.File]::WriteAllText($file, $Config, (New-Object Text.UTF8Encoding $false))
    if ($s.There) {
        Restart-Service -Name "WireGuardTunnel`$$Name" -Force -ErrorAction Stop
    } else {
        Invoke-WmWireGuard -Arguments @('/installtunnelservice', "`"$file`"") -Name $Name
    }
    # Up, not only there: a server that doesn't resolve stops it (the script fails, and runs again later)
    for ($i = 0; $i -lt 40 -and (Get-Service -Name "WireGuardTunnel`$$Name").Status -ne 'Running'; $i++) { Start-Sleep -Milliseconds 500 }
    if ((Get-Service -Name "WireGuardTunnel`$$Name").Status -ne 'Running') { throw "the tunnel $Name didn't start (the server's address resolves? WireGuard's log says why)" }
}

# The tunnel removed (the cleanup): its service uninstalled and its file; the computer's key kept, so a computer that
# joins the group again keeps the public key the server knows.
function Remove-WmWireGuardTunnel {
    param([Parameter(Mandatory = $true)][string]$Name)
    if ((Get-WmWireGuardService -Name $Name).Ours) {
        Invoke-WmWireGuard -Arguments @('/uninstalltunnelservice', $Name) -Name $Name -Gone
    }
    Remove-Item -LiteralPath (Join-Path $script:WmWireGuardDir "$Name.conf") -Force -ErrorAction SilentlyContinue
}
