# Tests for isolating a computer (lib\Isolation.ps1) and lifting it (agent/internal/winagent/lift.ps1, built into
# wmanager-agent), against a firewall kept in memory: Windows' own is the VM test's (agent/internal/e2e). To run
# (Pester 5):
#   Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser
#   Invoke-Pester .\tests

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\Isolation.ps1')
    . (Join-Path $root 'agent\internal\winagent\lift.ps1')

    # The firewall: rules by name, profiles by name, Group Policy's rules and profiles
    function Reset-Fw {
        $script:Fw = @{
            Rules       = [ordered]@{
                'RemoteDesktop-In' = @{ Enabled = 'True'; Action = 'Allow' }
                'Chrome-Out'       = @{ Enabled = 'True'; Action = 'Allow' }
                'Off-Already'      = @{ Enabled = 'False'; Action = 'Allow' }
                'Block-Telnet'     = @{ Enabled = 'True'; Action = 'Block' }
                'With[Bracket]'    = @{ Enabled = 'True'; Action = 'Allow' }
            }
            Profiles    = [ordered]@{
                Domain  = @{ Enabled = 'True'; DefaultInboundAction = 'NotConfigured'; DefaultOutboundAction = 'NotConfigured' }
                Private = @{ Enabled = 'True'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' }
                Public  = @{ Enabled = 'False'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' }
            }
            Gpo         = @()
            GpoProfiles = @()
            Log         = New-Object System.Collections.ArrayList   # what was done, in order
        }
    }
    function ruleObj($n) { [pscustomobject]@{ Name = $n; DisplayName = $n; Enabled = $script:Fw.Rules[$n].Enabled; Action = $script:Fw.Rules[$n].Action } }
    function Get-NetFirewallRule {
        param($PolicyStore, $Enabled, $Action, $ErrorAction)
        if ($PolicyStore -eq 'RSOP') { return $script:Fw.Gpo }
        foreach ($n in @($script:Fw.Rules.Keys)) {
            $r = $script:Fw.Rules[$n]
            if ($Enabled -and $r.Enabled -ne $Enabled) { continue }
            if ($Action -and $r.Action -ne $Action) { continue }
            ruleObj $n
        }
    }
    function New-NetFirewallRule {
        param($Name, $DisplayName, $Group, $Direction, $Protocol, $RemoteAddress, $RemotePort, $LocalPort, $Program, $Service, $IcmpType, $Action, $Profile, $Enabled)
        if ($script:Fw.Rules.Contains($Name)) { throw "$Name exists" }
        $script:Fw.Rules[$Name] = @{ Enabled = 'True'; Action = $Action; Direction = $Direction; Protocol = $Protocol
            RemoteAddress = $RemoteAddress; RemotePort = $RemotePort; Program = $Program; Service = $Service; IcmpType = $IcmpType }
        [void]$script:Fw.Log.Add("new $Name")
    }
    function Remove-NetFirewallRule { param([Parameter(ValueFromPipeline)]$InputObject) process { $script:Fw.Rules.Remove($InputObject.Name); [void]$script:Fw.Log.Add("remove $($InputObject.Name)") } }
    function Disable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$InputObject) process { $script:Fw.Rules[$InputObject.Name].Enabled = 'False' } }
    function Enable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$InputObject) process { $script:Fw.Rules[$InputObject.Name].Enabled = 'True' } }
    function Get-NetFirewallProfile {
        param($PolicyStore, $ErrorAction)
        if ($PolicyStore -eq 'RSOP') { return $script:Fw.GpoProfiles }
        foreach ($n in @($script:Fw.Profiles.Keys)) {
            $p = $script:Fw.Profiles[$n]
            [pscustomobject]@{ Name = $n; Enabled = $p.Enabled; DefaultInboundAction = $p.DefaultInboundAction; DefaultOutboundAction = $p.DefaultOutboundAction }
        }
    }
    function Set-NetFirewallProfile {
        param($PolicyStore, [switch]$All, [string[]]$Name, $Enabled, $DefaultInboundAction, $DefaultOutboundAction)
        $names = if ($All) { @($script:Fw.Profiles.Keys) } else { $Name }
        foreach ($n in $names) {
            $script:Fw.Profiles[$n] = @{ Enabled = [string]$Enabled; DefaultInboundAction = [string]$DefaultInboundAction; DefaultOutboundAction = [string]$DefaultOutboundAction }
        }
    }
    function Own { @($script:Fw.Rules.Keys | Where-Object { $_ -like 'wmanager-isolation-*' }) }
    function OwnRule($suffix) { $n = @(Own | Where-Object { $_ -like "*-$suffix" }); if ($n.Count -ne 1) { return $null }; $script:Fw.Rules[$n[0]] }

    $script:Agent = 'C:\Program Files\wmanager\wmanager-agent.exe'
    $script:ServiceSid = $true
    function Test-WmAgentServiceSid { $script:ServiceSid }   # the service's registry key, on Windows
}

Describe 'Enable-WmIsolation and Disable-WmIsolation' {
    BeforeEach {
        Reset-Fw
        $script:WmIsolationFile = Join-Path $TestDrive 'isolation.json'
        Remove-Item -LiteralPath $script:WmIsolationFile -ErrorAction SilentlyContinue
    }

    It 'lets through only the agent, DNS and the time through their services, DHCP, ICMP and RustDesk; blocks the rest' {
        $out = Enable-WmIsolation -Server 'https://wm.example.com:8443' -RustDesk '192.0.2.7' -AgentExe $script:Agent
        $a = OwnRule 'agent'
        $a.Program | Should -Be $script:Agent
        $a.Service | Should -Be 'wmanager'         # its service only: a copy of the program started otherwise isn't let out
        $a.RemoteAddress | Should -BeNullOrEmpty   # wherever it connects: a proxy, addresses that change
        (OwnRule 'dns-udp').Service | Should -Be 'dnscache'
        (OwnRule 'dns-udp').RemotePort | Should -Be '53'
        (OwnRule 'time').Service | Should -Be 'w32time'
        (OwnRule 'rustdesk-tcp').RemoteAddress | Should -Be @('192.0.2.7')
        (OwnRule 'rustdesk-tcp').RemotePort | Should -Be '21115-21119'
        (OwnRule 'rustdesk-udp').RemotePort | Should -Be '21116'
        (OwnRule 'icmpv4-in').IcmpType | Should -Be @('3:4')
        (OwnRule 'icmpv6-in').IcmpType | Should -Contain '135'
        OwnRule 'dhcp-in' | Should -Not -BeNullOrEmpty
        # Every other rule that allowed something: off (one with a wildcard's character too); a blocking one and one
        # off already as they were
        $script:Fw.Rules['RemoteDesktop-In'].Enabled | Should -Be 'False'
        $script:Fw.Rules['With[Bracket]'].Enabled | Should -Be 'False'
        $script:Fw.Rules['Block-Telnet'].Enabled | Should -Be 'True'
        foreach ($p in $script:Fw.Profiles.Values) {
            $p.Enabled | Should -Be 'True'; $p.DefaultInboundAction | Should -Be 'Block'; $p.DefaultOutboundAction | Should -Be 'Block'
        }
        ($out -join "`n") | Should -Match 'RustDesk server 192\.0\.2\.7'
        (Get-WmIsolation).Server | Should -Be 'https://wm.example.com:8443'
    }

    It 'lets no RustDesk through when the settings name none' {
        $out = Enable-WmIsolation -Server 'https://[2001:db8::1]/' -AgentExe $script:Agent
        @(Own | Where-Object { $_ -like '*rustdesk*' }).Count | Should -Be 0
        ($out -join "`n") | Should -Match 'name no RustDesk server'
    }

    It 'changes nothing when the RustDesk server has no address, or the server''s address isn''t one' {
        { Enable-WmIsolation -Server 'https://wm.example.com' -RustDesk 'no-such-host.invalid' -AgentExe $script:Agent } | Should -Throw
        { Enable-WmIsolation -Server 'http://wm.example.com' -AgentExe $script:Agent } | Should -Throw
        Test-Path -LiteralPath $script:WmIsolationFile | Should -BeFalse
        @(Own).Count | Should -Be 0
        $script:Fw.Rules['Chrome-Out'].Enabled | Should -Be 'True'
        $script:Fw.Profiles['Private'].DefaultOutboundAction | Should -Be 'Allow'
    }

    It 'changes nothing when Group Policy would cut the agent off or keep the computer from being isolated' {
        foreach ($gp in @(
                [pscustomobject]@{ Name = 'Domain'; AllowLocalFirewallRules = 'False'; Enabled = 'NotConfigured'; DefaultOutboundAction = 'NotConfigured' },
                [pscustomobject]@{ Name = 'Domain'; AllowLocalFirewallRules = 'NotConfigured'; Enabled = 'NotConfigured'; DefaultOutboundAction = 'Allow' })) {
            $script:Fw.GpoProfiles = @($gp)
            { Enable-WmIsolation -Server 'https://wm.example.com' -AgentExe $script:Agent } | Should -Throw '*nothing changed*'
        }
        Test-Path -LiteralPath $script:WmIsolationFile | Should -BeFalse
        @(Own).Count | Should -Be 0
    }

    It 'changes nothing when the agent''s service has no SID of its own (its rule would let it out no more)' {
        $script:ServiceSid = $false
        try {
            { Enable-WmIsolation -Server 'https://wm.example.com' -AgentExe $script:Agent } | Should -Throw '*no SID of its own*'
        } finally { $script:ServiceSid = $true }
        Test-Path -LiteralPath $script:WmIsolationFile | Should -BeFalse
        @(Own).Count | Should -Be 0
    }

    It 'makes its new rules before the old ones go, isolated again; puts the firewall back as it was' {
        Enable-WmIsolation -Server 'https://wm.example.com' -RustDesk '192.0.2.7' -AgentExe $script:Agent | Out-Null
        $since = (Get-WmIsolation).Since
        $first = @(Own)
        $script:Fw.Rules['Installer-Out'] = @{ Enabled = 'True'; Action = 'Allow' }   # made while isolated
        $script:Fw.Log.Clear()
        Enable-WmIsolation -Server 'https://wm.example.com' -AgentExe $script:Agent | Out-Null   # again: refreshed
        $firstRemove = [array]::IndexOf(@($script:Fw.Log | ForEach-Object { $_ -like 'remove *' }), $true)
        $lastNew = @($script:Fw.Log | Where-Object { $_ -like 'new *' }).Count - 1
        $firstRemove | Should -BeGreaterThan $lastNew
        @(Own | Where-Object { $first -contains $_ }).Count | Should -Be 0
        $script:Fw.Rules['Installer-Out'].Enabled | Should -Be 'False'
        @(Own | Where-Object { $_ -like '*rustdesk*' }).Count | Should -Be 0
        (Get-WmIsolation).Since | Should -Be $since   # the firewall as it was before the first
        $script:Fw.Rules.Remove('Chrome-Out')         # one removed meanwhile stays removed

        Disable-WmIsolation -RecordFile $script:WmIsolationFile | Should -Be 'lifted'
        $script:Fw.Rules['RemoteDesktop-In'].Enabled | Should -Be 'True'
        $script:Fw.Rules['With[Bracket]'].Enabled | Should -Be 'True'
        $script:Fw.Rules['Installer-Out'].Enabled | Should -Be 'True'
        $script:Fw.Rules['Off-Already'].Enabled | Should -Be 'False'
        $script:Fw.Rules.Contains('Chrome-Out') | Should -BeFalse
        @(Own).Count | Should -Be 0
        $script:Fw.Profiles['Domain'].DefaultInboundAction | Should -Be 'NotConfigured'
        $script:Fw.Profiles['Private'].DefaultOutboundAction | Should -Be 'Allow'
        $script:Fw.Profiles['Public'].Enabled | Should -Be 'False'
        Get-WmIsolation | Should -BeNullOrEmpty
    }

    It 'keeps the time it was isolated as its text, read and written back, when PowerShell 7 reads it as a DateTime' {
        Enable-WmIsolation -Server 'https://wm.example.com' -AgentExe $script:Agent | Out-Null
        # As PowerShell 7's ConvertFrom-Json gives the record: its time a DateTime (in local time), the rest as written
        $script:kept = Get-Content -LiteralPath $script:WmIsolationFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $script:kept.at = [datetime]::new(2026, 12, 29, 7, 15, 2, [DateTimeKind]::Utc).AddTicks(1234567).ToLocalTime()
        Mock ConvertFrom-Json { $script:kept }
        (Get-WmIsolation).Since | Should -BeExactly '2026-12-29T07:15:02.1234567Z'
        Enable-WmIsolation -Server 'https://wm.example.com' -AgentExe $script:Agent | Out-Null   # again: written back
        [IO.File]::ReadAllText($script:WmIsolationFile) | Should -Match '"at":\s*"2026-12-29T07:15:02\.1234567Z"'
    }

    It 'lifts without reading a record not to be trusted' {
        Enable-WmIsolation -Server 'https://wm.example.com' -AgentExe $script:Agent | Out-Null
        Disable-WmIsolation | Should -Be 'defaults'
        @(Own).Count | Should -Be 0
        Test-Path -LiteralPath $script:WmIsolationFile | Should -BeTrue   # not read, not removed
    }

    It 'lifts nothing when not isolated' {
        Disable-WmIsolation -RecordFile $script:WmIsolationFile | Should -Be 'none'
        $script:Fw.Rules['Chrome-Out'].Enabled | Should -Be 'True'
        $script:Fw.Profiles['Private'].DefaultOutboundAction | Should -Be 'Allow'
    }

    It 'never leaves the profiles blocking: without its record, Windows'' settings' {
        Enable-WmIsolation -Server 'https://wm.example.com' -AgentExe $script:Agent | Out-Null
        Remove-Item -LiteralPath $script:WmIsolationFile
        Disable-WmIsolation -RecordFile $script:WmIsolationFile | Should -Be 'defaults'
        foreach ($p in $script:Fw.Profiles.Values) {
            $p.Enabled | Should -Be 'True'; $p.DefaultInboundAction | Should -Be 'Block'; $p.DefaultOutboundAction | Should -Be 'Allow'
        }
        @(Own).Count | Should -Be 0
    }

    It 'tells of Group Policy''s rules that stay' {
        $script:Fw.Gpo = @([pscustomobject]@{ Name = 'gpo1'; DisplayName = 'Company VPN' })
        $out = Enable-WmIsolation -Server 'https://wm.example.com' -AgentExe $script:Agent
        ($out -join "`n") | Should -Match 'Group Policy sets 1 rules.*Company VPN'
    }
}
