# Isolating a computer (stage 5b-2, requirement 28, docs/agent.md "Isolating a computer"): Windows' firewall cuts it
# off the network but for what keeps it managed, reachable and on time:
# - the agent's service, wherever it connects (its server, through a proxy, at addresses that change): it only ever
#   talks to the server it was enrolled with, and the rule is for its program running as the service wmanager (its own
#   SID in its token): a copy of the program started otherwise, by malware say, isn't let out;
# - DNS through Windows' DNS client (the service Dnscache: any server, a laptop moving between networks), DHCP (v4, v6),
#   the time through Windows' time service (a clock drifting past the server's minutes would cut the agent off), and
#   the ICMP that IPv4 and IPv6 need (path MTU, IPv6's neighbor, router and multicast listener discovery);
# - the company's RustDesk server (ID and relay: TCP 21115-21119, UDP 21116), when the state's settings name one
#   (rustdesk_server): a technician still reaches the computer through its relay.
# Everything else is blocked, both ways: the firewall's profiles on, blocking by default, and every rule of the local
# store that allows something turned off. Group Policy that would keep the agent's rule from counting, or the
# profiles from blocking, refuses it before anything changes; Group Policy's rules that allow something are told.
#
# The firewall as it was is kept first (state\isolation.json): the profiles' settings and the rules turned off.
# Lifting it is wmanager-agent's (isolation off, which the action release runs: agent/internal/winagent/lift.ps1),
# which puts the firewall back as it was. Isolating again refreshes RustDesk's addresses and turns off rules made
# since. Nothing lifts it by itself: an infected computer comes back only when a person decides (decided 2026-11-30).
#
# Needs Common.ps1 (the paths). Windows PowerShell 5.1 and the NetSecurity module (Windows 10 and later).

$script:WmIsolationFile   = Join-Path $script:WmStateDir 'isolation.json'
$script:WmIsolationPrefix = 'wmanager-isolation-'
$script:WmIsolationGroup  = 'wmanager isolation'
$script:WmRustDeskTcp     = '21115-21119'
$script:WmRustDeskUdp     = '21116'
$script:WmSvchost         = '%SystemRoot%\system32\svchost.exe'

# The record's time (at) as it was written, UTC in ISO 8601 ('o'): PowerShell 7's ConvertFrom-Json gives it as a
# DateTime, whose [string] is another text (the culture's, without its zone) and which ConvertTo-Json writes another
# way; Windows PowerShell's keeps the text.
function ConvertTo-WmIsolationTime {
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('o') }
    return [string]$Value
}

# Whether the computer is isolated: its record, with when (UTC, ISO 8601), or $null.
function Get-WmIsolation {
    if (-not (Test-Path -LiteralPath $script:WmIsolationFile -PathType Leaf)) { return $null }
    $rec = Get-Content -LiteralPath $script:WmIsolationFile -Raw -Encoding UTF8 | ConvertFrom-Json
    return [pscustomobject]@{ Since = (ConvertTo-WmIsolationTime $rec.at); Server = [string]$rec.server; RustDesk = [string]$rec.rustdesk }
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

# Group Policy that would make isolating cut the agent off (local rules not counted) or not isolate (a profile off or
# letting everything out): why, one line each; none when it can go on.
function Get-WmIsolationPolicyProblems {
    $why = @()
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore RSOP -ErrorAction SilentlyContinue)) {
        if ([string]$p.AllowLocalFirewallRules -eq 'False') { $why += "$($p.Name): Group Policy counts no local rule (the agent's neither)" }
        if ([string]$p.Enabled -eq 'False') { $why += "$($p.Name): Group Policy turns the firewall off" }
        if ([string]$p.DefaultOutboundAction -eq 'Allow') { $why += "$($p.Name): Group Policy lets everything out" }
    }
    return $why
}

# Whether the agent's service has a SID of its own (ServiceSidType: unrestricted, or restricted), which the agent's rule
# needs: without it the rule would let the agent out no more, and the computer would be cut off its management.
function Test-WmAgentServiceSid {
    $t = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\wmanager' -Name ServiceSidType -ErrorAction SilentlyContinue).ServiceSidType
    return ($t -eq 1 -or $t -eq 3)
}

# What isolation lets through, worked out before anything changes: an error here leaves the firewall as it is.
function Get-WmIsolationTargets {
    param([Parameter(Mandatory)][string]$Server, [string]$RustDesk = '', [Parameter(Mandatory)][string]$AgentExe)
    $u = [Uri]$Server
    if (-not $u.IsAbsoluteUri -or $u.Scheme -ne 'https' -or -not $u.Host) { throw "not the server's address: $Server" }
    if ($AgentExe -notmatch '^[A-Za-z]:\\.+\.exe$') { throw "not wmanager-agent's path: $AgentExe" }   # an empty rule's program would be any
    $t = [ordered]@{ Server = $Server; AgentExe = $AgentExe; RustDesk = $RustDesk.Trim(); RustDeskAddresses = @() }
    if ($t.RustDesk) { $t.RustDeskAddresses = @(Resolve-WmIsolationHost -Name $t.RustDesk) }
    return [pscustomobject]$t
}

# The rules isolation adds, as New-NetFirewallRule's parameters, their names under the prefix and the generation
# given (new ones are made before the old ones go: an isolated computer is never without them).
function Get-WmIsolationRules {
    param([Parameter(Mandatory)]$Targets, [Parameter(Mandatory)][string]$Generation)
    $p = "$($script:WmIsolationPrefix)$Generation-"
    $icmp6 = @('1', '2', '3', '4', '130', '131', '132', '133', '134', '135', '136', '143')
    $rules = @(
        @{ Name = "${p}agent"; Direction = 'Outbound'; Protocol = 'TCP'; Program = $Targets.AgentExe; Service = 'wmanager' }
        @{ Name = "${p}dns-udp"; Direction = 'Outbound'; Protocol = 'UDP'; RemotePort = '53'; Program = $script:WmSvchost; Service = 'dnscache' }
        @{ Name = "${p}dns-tcp"; Direction = 'Outbound'; Protocol = 'TCP'; RemotePort = '53'; Program = $script:WmSvchost; Service = 'dnscache' }
        @{ Name = "${p}time"; Direction = 'Outbound'; Protocol = 'UDP'; RemotePort = '123'; Program = $script:WmSvchost; Service = 'w32time' }
        @{ Name = "${p}dhcp-out"; Direction = 'Outbound'; Protocol = 'UDP'; LocalPort = '68'; RemotePort = '67' }
        @{ Name = "${p}dhcp-in"; Direction = 'Inbound'; Protocol = 'UDP'; LocalPort = '68'; RemotePort = '67' }
        @{ Name = "${p}dhcpv6-out"; Direction = 'Outbound'; Protocol = 'UDP'; LocalPort = '546'; RemotePort = '547' }
        @{ Name = "${p}dhcpv6-in"; Direction = 'Inbound'; Protocol = 'UDP'; LocalPort = '546'; RemotePort = '547' }
        @{ Name = "${p}icmpv4-out"; Direction = 'Outbound'; Protocol = 'ICMPv4'; IcmpType = @('3:4') }
        @{ Name = "${p}icmpv4-in"; Direction = 'Inbound'; Protocol = 'ICMPv4'; IcmpType = @('3:4') }
        @{ Name = "${p}icmpv6-out"; Direction = 'Outbound'; Protocol = 'ICMPv6'; IcmpType = $icmp6 }
        @{ Name = "${p}icmpv6-in"; Direction = 'Inbound'; Protocol = 'ICMPv6'; IcmpType = $icmp6 }
    )
    if ($Targets.RustDeskAddresses.Count -gt 0) {
        $rules += @{ Name = "${p}rustdesk-tcp"; Direction = 'Outbound'; Protocol = 'TCP'; RemoteAddress = $Targets.RustDeskAddresses; RemotePort = $script:WmRustDeskTcp }
        $rules += @{ Name = "${p}rustdesk-udp"; Direction = 'Outbound'; Protocol = 'UDP'; RemoteAddress = $Targets.RustDeskAddresses; RemotePort = $script:WmRustDeskUdp }
    }
    return $rules
}

# The local rules that allow something and are on (not isolation's own): those isolation turns off, as objects
# (passed on to Disable-NetFirewallRule: asking for hundreds by -Name is a WMI quota violation, and -Name takes
# wildcards).
function Get-WmAllowingRules {
    return @(Get-NetFirewallRule -PolicyStore PersistentStore -Enabled True -Action Allow -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike "$($script:WmIsolationPrefix)*" })
}

function Write-WmIsolationRecord {
    param([Parameter(Mandatory)]$Record)
    $tmp = "$($script:WmIsolationFile).tmp"
    [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $Record -Depth 5), (New-Object Text.UTF8Encoding $false))
    Move-Item -LiteralPath $tmp -Destination $script:WmIsolationFile -Force
}

# Isolates the computer (again: refreshed). It writes what it does to the output, for the run's output in the panel.
function Enable-WmIsolation {
    param([Parameter(Mandatory)][string]$Server, [string]$RustDesk = '', [Parameter(Mandatory)][string]$AgentExe)
    $problems = @(Get-WmIsolationPolicyProblems)
    if (-not (Test-WmAgentServiceSid)) { $problems += "the service wmanager has no SID of its own (an agent installed before it had one: update the agent)" }
    if ($problems.Count -gt 0) { throw "Not isolated (nothing changed): $($problems -join '; ')" }
    $t = Get-WmIsolationTargets -Server $Server -RustDesk $RustDesk -AgentExe $AgentExe
    $rec = $null
    if (Test-Path -LiteralPath $script:WmIsolationFile -PathType Leaf) {
        $rec = Get-Content -LiteralPath $script:WmIsolationFile -Raw -Encoding UTF8 | ConvertFrom-Json
        # Written back: its time as it was written (the agent reads it), not as PowerShell 7 read it
        if ($rec -and $rec.PSObject.Properties['at']) { $rec.at = ConvertTo-WmIsolationTime $rec.at }
    }
    if (-not $rec) {
        # The firewall as it was, kept before anything changes
        $profiles = @(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {
                [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled
                    default_inbound = [string]$_.DefaultInboundAction; default_outbound = [string]$_.DefaultOutboundAction } })
        $rec = [pscustomobject]@{ version = 1; at = (Get-Date).ToUniversalTime().ToString('o'); profiles = $profiles; disabled = @() }
    }
    $off = @(Get-WmAllowingRules)
    $offNames = @($off | ForEach-Object { [string]$_.Name })
    $rec | Add-Member -NotePropertyName disabled -NotePropertyValue @(@($rec.disabled) + $offNames | Where-Object { $_ } | Sort-Object -Unique) -Force
    $rec | Add-Member -NotePropertyName server -NotePropertyValue $Server -Force
    $rec | Add-Member -NotePropertyName rustdesk -NotePropertyValue $t.RustDesk -Force
    Write-WmIsolationRecord -Record $rec

    # Its own rules: the new ones first, then the old ones go
    $old = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$($script:WmIsolationPrefix)*" })
    $gen = [guid]::NewGuid().ToString('N').Substring(0, 8)
    foreach ($r in (Get-WmIsolationRules -Targets $t -Generation $gen)) {
        New-NetFirewallRule @r -DisplayName $r.Name -Group $script:WmIsolationGroup -Action Allow -Profile Any -Enabled True | Out-Null
    }
    if ($old.Count -gt 0) { $old | Remove-NetFirewallRule }
    if ($off.Count -gt 0) { $off | Disable-NetFirewallRule }
    Set-NetFirewallProfile -PolicyStore PersistentStore -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block

    Write-Output "Isolated: only wmanager-agent's service (to its server $Server), DNS and the time through Windows' services, DHCP and the ICMP the network needs are let through."
    if ($t.RustDesk) { Write-Output "The company's RustDesk server $($t.RustDesk) ($($t.RustDeskAddresses -join ', ')) is let through too." }
    else { Write-Output "The state's settings name no RustDesk server: none is let through." }
    Write-Output "$($off.Count) rules that allowed something turned off now ($(@($rec.disabled).Count) in all, turned back on when it is lifted)."
    # Group Policy's: not the computer's to change
    $gpo = @(Get-NetFirewallRule -PolicyStore RSOP -Enabled True -Action Allow -ErrorAction SilentlyContinue)
    if ($gpo.Count -gt 0) {
        Write-Output "Warning: Group Policy sets $($gpo.Count) rules that allow something; they stay: $((@($gpo | Select-Object -First 10 | ForEach-Object { $_.DisplayName }) -join '; '))"
    }
}
