# Tests for isolating a computer (lib\Isolation.ps1), against a firewall kept in memory: Windows' own is the VM
# test's (agent/internal/e2e). To run (Pester 5):
#   Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser
#   Invoke-Pester .\tests

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\Isolation.ps1')

    # The firewall: rules by name (enabled, action, and what made them), profiles by name
    function Reset-Fw {
        $script:Fw = @{
            Rules    = [ordered]@{
                'RemoteDesktop-In' = @{ Enabled = 'True'; Action = 'Allow' }
                'Chrome-Out'       = @{ Enabled = 'True'; Action = 'Allow' }
                'Off-Already'      = @{ Enabled = 'False'; Action = 'Allow' }
                'Block-Telnet'     = @{ Enabled = 'True'; Action = 'Block' }
            }
            Profiles = [ordered]@{
                Domain  = @{ Enabled = 'True'; DefaultInboundAction = 'NotConfigured'; DefaultOutboundAction = 'NotConfigured' }
                Private = @{ Enabled = 'True'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' }
                Public  = @{ Enabled = 'False'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' }
            }
            Gpo      = @()
        }
    }
    function ruleObj($n) { [pscustomobject]@{ Name = $n; DisplayName = $n; Enabled = $script:Fw.Rules[$n].Enabled; Action = $script:Fw.Rules[$n].Action } }
    function Get-NetFirewallRule {
        param($PolicyStore, $Enabled, $Action, [string[]]$Name, $ErrorAction)
        if ($PolicyStore -eq 'RSOP') { return $script:Fw.Gpo }
        foreach ($n in @($script:Fw.Rules.Keys)) {
            $r = $script:Fw.Rules[$n]
            if ($Name -and $Name -notcontains $n) { continue }
            if ($Enabled -and $r.Enabled -ne $Enabled) { continue }
            if ($Action -and $r.Action -ne $Action) { continue }
            ruleObj $n
        }
    }
    function New-NetFirewallRule {
        param($Name, $DisplayName, $Group, $Direction, $Protocol, $RemoteAddress, $RemotePort, $LocalPort, $Program, $IcmpType, $Action, $Profile, $Enabled)
        $script:Fw.Rules[$Name] = @{ Enabled = 'True'; Action = $Action; Direction = $Direction; Protocol = $Protocol
            RemoteAddress = $RemoteAddress; RemotePort = $RemotePort; Program = $Program; Group = $Group }
    }
    function Remove-NetFirewallRule { param([Parameter(ValueFromPipeline)]$InputObject) process { $script:Fw.Rules.Remove($InputObject.Name) } }
    function Disable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$InputObject) process { $script:Fw.Rules[$InputObject.Name].Enabled = 'False' } }
    function Enable-NetFirewallRule { param([Parameter(ValueFromPipeline)]$InputObject) process { $script:Fw.Rules[$InputObject.Name].Enabled = 'True' } }
    function Get-NetFirewallProfile {
        param($PolicyStore)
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
    function Get-DnsClientServerAddress { param($ErrorAction) @([pscustomobject]@{ ServerAddresses = @('10.0.2.3') }, [pscustomobject]@{ ServerAddresses = @() }) }

    $script:Agent = 'C:\Program Files\wmanager\wmanager-agent.exe'
}

Describe 'Enable-WmIsolation and Disable-WmIsolation' {
    BeforeEach {
        Reset-Fw
        $script:WmIsolationFile = Join-Path $TestDrive 'isolation.json'
        Remove-Item -LiteralPath $script:WmIsolationFile -ErrorAction SilentlyContinue
    }

    It 'lets through only the server (for the agent), DNS, DHCP, IPv6 discovery and RustDesk; blocks the rest' {
        $out = Enable-WmIsolation -Server 'https://10.0.2.2:8443' -RustDesk '192.0.2.7' -AgentExe $script:Agent
        $r = $script:Fw.Rules
        $r['wmanager-isolation-server'].RemoteAddress | Should -Be @('10.0.2.2')
        $r['wmanager-isolation-server'].RemotePort | Should -Be '8443'
        $r['wmanager-isolation-server'].Program | Should -Be $script:Agent
        $r['wmanager-isolation-server'].Direction | Should -Be 'Outbound'
        $r['wmanager-isolation-dns-udp'].RemoteAddress | Should -Be @('10.0.2.3')
        $r['wmanager-isolation-rustdesk-tcp'].RemoteAddress | Should -Be @('192.0.2.7')
        $r['wmanager-isolation-rustdesk-tcp'].RemotePort | Should -Be '21115-21119'
        $r['wmanager-isolation-rustdesk-udp'].RemotePort | Should -Be '21116'
        $r.Contains('wmanager-isolation-dhcp-in') | Should -BeTrue
        $r.Contains('wmanager-isolation-icmpv6-in') | Should -BeTrue
        # Every other rule that allowed something: off; a blocking one and one off already as they were
        $r['RemoteDesktop-In'].Enabled | Should -Be 'False'
        $r['Chrome-Out'].Enabled | Should -Be 'False'
        $r['Block-Telnet'].Enabled | Should -Be 'True'
        foreach ($p in $script:Fw.Profiles.Values) {
            $p.Enabled | Should -Be 'True'; $p.DefaultInboundAction | Should -Be 'Block'; $p.DefaultOutboundAction | Should -Be 'Block'
        }
        ($out -join "`n") | Should -Match 'RustDesk server 192\.0\.2\.7'
        (Get-WmIsolation).Server | Should -Be 'https://10.0.2.2:8443'
    }

    It 'lets no RustDesk through when the settings name none' {
        $out = Enable-WmIsolation -Server 'https://[2001:db8::1]/' -AgentExe $script:Agent
        $script:Fw.Rules['wmanager-isolation-server'].RemoteAddress | Should -Be @('2001:db8::1')
        $script:Fw.Rules['wmanager-isolation-server'].RemotePort | Should -Be '443'
        @($script:Fw.Rules.Keys | Where-Object { $_ -like '*rustdesk*' }).Count | Should -Be 0
        ($out -join "`n") | Should -Match 'name no RustDesk server'
    }

    It 'changes nothing when the server has no address' {
        { Enable-WmIsolation -Server 'https://no-such-host.invalid' -AgentExe $script:Agent } | Should -Throw
        Test-Path -LiteralPath $script:WmIsolationFile | Should -BeFalse
        $script:Fw.Rules['Chrome-Out'].Enabled | Should -Be 'True'
        $script:Fw.Profiles['Private'].DefaultOutboundAction | Should -Be 'Allow'
        { Enable-WmIsolation -Server 'http://10.0.2.2' -AgentExe $script:Agent } | Should -Throw
    }

    It 'puts the firewall back as it was, even isolated twice with a rule made between' {
        Enable-WmIsolation -Server 'https://10.0.2.2:8443' -RustDesk '192.0.2.7' -AgentExe $script:Agent | Out-Null
        $since = (Get-WmIsolation).Since
        $script:Fw.Rules['Installer-Out'] = @{ Enabled = 'True'; Action = 'Allow' }   # made while isolated
        Enable-WmIsolation -Server 'https://10.0.2.2:8443' -AgentExe $script:Agent | Out-Null   # again: refreshed
        $script:Fw.Rules['Installer-Out'].Enabled | Should -Be 'False'
        @($script:Fw.Rules.Keys | Where-Object { $_ -like '*rustdesk*' }).Count | Should -Be 0
        (Get-WmIsolation).Since | Should -Be $since   # the firewall as it was before the first
        $script:Fw.Rules.Remove('Chrome-Out')         # one removed meanwhile stays removed

        $out = Disable-WmIsolation
        ($out -join "`n") | Should -Match 'Isolation lifted'
        $script:Fw.Rules['RemoteDesktop-In'].Enabled | Should -Be 'True'
        $script:Fw.Rules['Installer-Out'].Enabled | Should -Be 'True'
        $script:Fw.Rules['Off-Already'].Enabled | Should -Be 'False'
        $script:Fw.Rules.Contains('Chrome-Out') | Should -BeFalse
        @($script:Fw.Rules.Keys | Where-Object { $_ -like 'wmanager-isolation-*' }).Count | Should -Be 0
        $script:Fw.Profiles['Domain'].DefaultInboundAction | Should -Be 'NotConfigured'
        $script:Fw.Profiles['Private'].DefaultOutboundAction | Should -Be 'Allow'
        $script:Fw.Profiles['Public'].Enabled | Should -Be 'False'
        Get-WmIsolation | Should -BeNullOrEmpty
    }

    It 'lifts nothing when not isolated, and says so' {
        (Disable-WmIsolation) -join "`n" | Should -Match 'Not isolated'
        $script:Fw.Rules['Chrome-Out'].Enabled | Should -Be 'True'
    }

    It 'tells of Group Policy''s rules that stay' {
        $script:Fw.Gpo = @([pscustomobject]@{ Name = 'gpo1'; DisplayName = 'Company VPN' })
        $out = Enable-WmIsolation -Server 'https://10.0.2.2' -AgentExe $script:Agent
        ($out -join "`n") | Should -Match 'Group Policy sets 1 rules.*Company VPN'
    }
}
