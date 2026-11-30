# Isolating a computer (stage 5b-2, requirement 28, docs/agent.md "Isolating a computer"): Windows' firewall cuts it
# off the network but for what keeps it managed and reachable:
# - the wmanager server, for wmanager-agent alone (its port, the addresses its name has now);
# - DNS to the DNS servers the network adapters have, and DHCP (v4 and v6) and IPv6's neighbor discovery;
# - the company's RustDesk server (ID and relay: TCP 21115-21119, UDP 21116), when the state's settings name one
#   (rustdesk_server), so a technician can still reach the computer through its relay.
# Everything else is blocked, both ways: the firewall's profiles on, blocking by default, and every rule that allows
# something (the local ones: Group Policy's aren't the computer's to change, and are told) turned off.
#
# The firewall as it was is kept first (state\isolation.json): the profiles' settings and the rules turned off. Lifting
# it (the action release, or `wmanager-agent isolation off` run by an administrator at the computer) puts it back as
# it was. Isolating again refreshes the addresses (the names resolved anew) and turns off rules made since. Nothing
# lifts it by itself: an infected computer comes back only when a person decides (decided 2026-11-30).
#
# Needs Common.ps1 (the paths). Windows PowerShell 5.1 and the NetSecurity module (Windows 10 and later).

$script:WmIsolationFile   = Join-Path $script:WmStateDir 'isolation.json'
$script:WmIsolationPrefix = 'wmanager-isolation-'
$script:WmIsolationGroup  = 'wmanager isolation'
$script:WmRustDeskTcp     = '21115-21119'
$script:WmRustDeskUdp     = '21116'

# Whether the computer is isolated: its record, with when (UTC, ISO 8601), or $null.
function Get-WmIsolation {
    if (-not (Test-Path -LiteralPath $script:WmIsolationFile -PathType Leaf)) { return $null }
    $rec = Get-Content -LiteralPath $script:WmIsolationFile -Raw -Encoding UTF8 | ConvertFrom-Json
    return [pscustomobject]@{ Since = [string]$rec.at; Server = [string]$rec.server; RustDesk = [string]$rec.rustdesk }
}

# The addresses a name (or an address) has now; throws when it has none.
function Resolve-WmIsolationHost {
    param([Parameter(Mandatory)][string]$Name)
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($Name.Trim('[', ']'), [ref]$ip)) { return @($ip.ToString()) }
    $a = @([System.Net.Dns]::GetHostAddresses($Name) | Where-Object {
            $_.AddressFamily -eq 'InterNetwork' -or $_.AddressFamily -eq 'InterNetworkV6' } | ForEach-Object { $_.ToString() } |
        Sort-Object -Unique)
    if ($a.Count -eq 0) { throw "$Name has no address" }
    return $a
}

# What isolation lets through, worked out before anything changes: an error here leaves the firewall as it is (a
# server it can't resolve would cut the computer off its management).
function Get-WmIsolationTargets {
    param([Parameter(Mandatory)][string]$Server, [string]$RustDesk = '', [Parameter(Mandatory)][string]$AgentExe)
    $u = [Uri]$Server
    if (-not $u.IsAbsoluteUri -or $u.Scheme -ne 'https' -or -not $u.Host) { throw "not the server's address: $Server" }
    $dns = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } |
        Where-Object { $_ } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    $t = [ordered]@{
        Server = $Server; ServerAddresses = @(Resolve-WmIsolationHost -Name $u.Host); ServerPort = [string]$u.Port
        AgentExe = $AgentExe; Dns = $dns; RustDesk = $RustDesk.Trim(); RustDeskAddresses = @()
    }
    if ($t.RustDesk) { $t.RustDeskAddresses = @(Resolve-WmIsolationHost -Name $t.RustDesk) }
    return [pscustomobject]$t
}

# The rules isolation adds, as New-NetFirewallRule's parameters.
function Get-WmIsolationRules {
    param([Parameter(Mandatory)]$Targets)
    $p = $script:WmIsolationPrefix
    $rules = @(
        @{ Name = "${p}server"; Direction = 'Outbound'; Protocol = 'TCP'; RemoteAddress = $Targets.ServerAddresses; RemotePort = $Targets.ServerPort; Program = $Targets.AgentExe }
        @{ Name = "${p}dhcp-out"; Direction = 'Outbound'; Protocol = 'UDP'; LocalPort = '68'; RemotePort = '67' }
        @{ Name = "${p}dhcp-in"; Direction = 'Inbound'; Protocol = 'UDP'; LocalPort = '68'; RemotePort = '67' }
        @{ Name = "${p}dhcpv6-out"; Direction = 'Outbound'; Protocol = 'UDP'; LocalPort = '546'; RemotePort = '547' }
        @{ Name = "${p}dhcpv6-in"; Direction = 'Inbound'; Protocol = 'UDP'; LocalPort = '546'; RemotePort = '547' }
        # IPv6's neighbor and router discovery, and "packet too big": without them IPv6 doesn't work at all
        @{ Name = "${p}icmpv6-out"; Direction = 'Outbound'; Protocol = 'ICMPv6'; IcmpType = @('2', '133', '134', '135', '136') }
        @{ Name = "${p}icmpv6-in"; Direction = 'Inbound'; Protocol = 'ICMPv6'; IcmpType = @('2', '133', '134', '135', '136') }
    )
    if ($Targets.Dns.Count -gt 0) {
        $rules += @{ Name = "${p}dns-udp"; Direction = 'Outbound'; Protocol = 'UDP'; RemoteAddress = $Targets.Dns; RemotePort = '53' }
        $rules += @{ Name = "${p}dns-tcp"; Direction = 'Outbound'; Protocol = 'TCP'; RemoteAddress = $Targets.Dns; RemotePort = '53' }
    }
    if ($Targets.RustDeskAddresses.Count -gt 0) {
        $rules += @{ Name = "${p}rustdesk-tcp"; Direction = 'Outbound'; Protocol = 'TCP'; RemoteAddress = $Targets.RustDeskAddresses; RemotePort = $script:WmRustDeskTcp }
        $rules += @{ Name = "${p}rustdesk-udp"; Direction = 'Outbound'; Protocol = 'UDP'; RemoteAddress = $Targets.RustDeskAddresses; RemotePort = $script:WmRustDeskUdp }
    }
    return $rules
}

# The local rules that allow something and are on (not isolation's own): those isolation turns off.
function Get-WmAllowingRules {
    return @(Get-NetFirewallRule -PolicyStore PersistentStore -Enabled True -Action Allow -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike "$($script:WmIsolationPrefix)*" } | ForEach-Object { [string]$_.Name })
}

function Write-WmIsolationRecord {
    param([Parameter(Mandatory)]$Record)
    $tmp = "$($script:WmIsolationFile).tmp"
    [IO.File]::WriteAllText($tmp, ($Record | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding $false))
    Move-Item -LiteralPath $tmp -Destination $script:WmIsolationFile -Force
}

# Isolates the computer (again: refreshed). It writes what it does to the output, for the run's output in the panel.
function Enable-WmIsolation {
    param([Parameter(Mandatory)][string]$Server, [string]$RustDesk = '', [Parameter(Mandatory)][string]$AgentExe)
    $t = Get-WmIsolationTargets -Server $Server -RustDesk $RustDesk -AgentExe $AgentExe
    $rec = $null
    if (Test-Path -LiteralPath $script:WmIsolationFile -PathType Leaf) {
        $rec = Get-Content -LiteralPath $script:WmIsolationFile -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    if (-not $rec) {
        # The firewall as it was, kept before anything changes
        $profiles = @(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {
                [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled
                    default_inbound = [string]$_.DefaultInboundAction; default_outbound = [string]$_.DefaultOutboundAction } })
        $rec = [pscustomobject]@{ version = 1; at = (Get-Date).ToUniversalTime().ToString('o'); profiles = $profiles; disabled = @() }
    }
    $off = @(Get-WmAllowingRules)
    $rec | Add-Member -NotePropertyName disabled -NotePropertyValue @(@($rec.disabled) + $off | Where-Object { $_ } | Sort-Object -Unique) -Force
    $rec | Add-Member -NotePropertyName server -NotePropertyValue $Server -Force
    $rec | Add-Member -NotePropertyName rustdesk -NotePropertyValue $t.RustDesk -Force
    Write-WmIsolationRecord -Record $rec

    # Its own rules, made anew (the addresses as the names have them now)
    Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like "$($script:WmIsolationPrefix)*" } | Remove-NetFirewallRule
    foreach ($r in (Get-WmIsolationRules -Targets $t)) {
        New-NetFirewallRule @r -DisplayName $r.Name -Group $script:WmIsolationGroup -Action Allow -Profile Any -Enabled True | Out-Null
    }
    if ($off.Count -gt 0) { Get-NetFirewallRule -PolicyStore PersistentStore -Name $off | Disable-NetFirewallRule }
    Set-NetFirewallProfile -PolicyStore PersistentStore -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block

    Write-Output "Isolated: only the wmanager server ($($t.ServerAddresses -join ', '), port $($t.ServerPort), for wmanager-agent), DNS ($(if ($t.Dns.Count) { $t.Dns -join ', ' } else { 'no server' })) and DHCP are let through."
    if ($t.RustDesk) { Write-Output "The company's RustDesk server $($t.RustDesk) ($($t.RustDeskAddresses -join ', ')) is let through too." }
    else { Write-Output "The state's settings name no RustDesk server: none is let through." }
    Write-Output "$($off.Count) rules that allowed something turned off now ($(@($rec.disabled).Count) in all, turned back on when it is lifted)."
    # Group Policy's: not the computer's to change
    $gpo = @(Get-NetFirewallRule -PolicyStore RSOP -Enabled True -Action Allow -ErrorAction SilentlyContinue)
    if ($gpo.Count -gt 0) {
        Write-Output "Warning: Group Policy sets $($gpo.Count) rules that allow something; they stay: $((@($gpo | Select-Object -First 10 | ForEach-Object { $_.DisplayName }) -join '; '))"
    }
    $active = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { [string]$_.DefaultOutboundAction -ne 'Block' -or [string]$_.Enabled -ne 'True' })
    if ($active.Count -gt 0) {
        Write-Output "Warning: Group Policy keeps profiles from blocking: $((@($active | ForEach-Object { $_.Name }) -join ', '))"
    }
}

# Lifts the isolation: the firewall put back as it was (its profiles, the rules turned off), its own rules removed, the
# record last (lifting cut short can be done again).
function Disable-WmIsolation {
    $rec = $null
    if (Test-Path -LiteralPath $script:WmIsolationFile -PathType Leaf) {
        $rec = Get-Content -LiteralPath $script:WmIsolationFile -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    if ($rec) {
        foreach ($p in @($rec.profiles)) {
            Set-NetFirewallProfile -PolicyStore PersistentStore -Name $p.name -Enabled $p.enabled `
                -DefaultInboundAction $p.default_inbound -DefaultOutboundAction $p.default_outbound
        }
        $names = @($rec.disabled | Where-Object { $_ })
        if ($names.Count -gt 0) {
            # Those still there (one removed since stays removed)
            Get-NetFirewallRule -PolicyStore PersistentStore -Name $names -ErrorAction SilentlyContinue | Enable-NetFirewallRule
        }
    }
    Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like "$($script:WmIsolationPrefix)*" } | Remove-NetFirewallRule
    if ($rec) {
        Remove-Item -LiteralPath $script:WmIsolationFile -Force
        Write-Output "Isolation lifted: the firewall is as it was before ($(@($rec.disabled).Count) rules turned back on)."
    } else {
        Write-Output 'Not isolated: nothing to lift.'
    }
}
