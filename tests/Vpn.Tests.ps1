# Tests for Windows' own VPN connections (lib\Vpn.ps1, the library's vpn-windows item). To run (Pester 5):
#   Invoke-Pester .\tests\Vpn.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\Vpn.ps1')
    # Windows' VPN commands (none on Linux), for the mocks
    function Get-VpnConnection { param([switch]$AllUserConnection, [string]$Name) }
    function Add-VpnConnection { param($Name, $ServerAddress, $TunnelType, $AuthenticationMethod, $EncryptionLevel, [switch]$AllUserConnection, $SplitTunneling, $RememberCredential, [switch]$Force, $DnsSuffix, $L2tpPsk) }
    function Set-VpnConnection { param($Name, $ServerAddress, $TunnelType, $AuthenticationMethod, $EncryptionLevel, [switch]$AllUserConnection, $SplitTunneling, $RememberCredential, [switch]$Force, $DnsSuffix, $L2tpPsk) }
    function Add-VpnConnectionRoute { param($ConnectionName, $DestinationPrefix, [switch]$AllUserConnection) }
    function Remove-VpnConnectionRoute { param($ConnectionName, $DestinationPrefix, [switch]$AllUserConnection) }
}

Describe 'Test-WmVpnSettings' {
    It 'takes what Windows takes, and says what is wrong' {
        Test-WmVpnSettings -Name 'Office VPN' -Server 'vpn.example.com' -Protocol 'IKEv2' -Authentication 'EAP' | Should -BeExactly ''
        Test-WmVpnSettings -Name 'Office VPN' -Server '203.0.113.7' -Protocol 'L2TP' -Authentication 'MSChapv2' -Psk 'k' -Routes '10.0.0.0/8; 192.168.1.0/24,fd00::/8' -DnsSuffix 'corp.example.com' |
            Should -BeExactly ''
        Test-WmVpnSettings -Name 'a"b' -Server 'v' -Protocol 'IKEv2' -Authentication 'EAP' | Should -Match "connection's name"
        Test-WmVpnSettings -Name 'Office' -Server 'vpn example' -Protocol 'IKEv2' -Authentication 'EAP' | Should -Match "server's address"
        Test-WmVpnSettings -Name 'Office' -Server 'v' -Protocol 'PPTP' -Authentication 'EAP' | Should -Match 'Protocol must be'
        Test-WmVpnSettings -Name 'Office' -Server 'v' -Protocol 'IKEv2' -Authentication 'MSChapv2' | Should -Match 'EAP, MachineCertificate'
        Test-WmVpnSettings -Name 'Office' -Server 'v' -Protocol 'L2TP' -Authentication 'MSChapv2' | Should -Match 'pre-shared key'
        Test-WmVpnSettings -Name 'Office' -Server 'v' -Protocol 'SSTP' -Authentication 'EAP' -Routes '10.0.0.0/33' | Should -Match 'a route must be'
        foreach ($bad in '999.1.1.1/8', ':::::/8', '10.0.0.0', '10.1/8', 'fd00::/129') {
            Test-WmVpnSettings -Name 'Office' -Server 'v' -Protocol 'SSTP' -Authentication 'EAP' -Routes $bad | Should -Match 'a route must be' -Because $bad
        }
        Test-WmVpnSettings -Name ' Office' -Server 'v' -Protocol 'SSTP' -Authentication 'EAP' | Should -Match "connection's name"
        Test-WmVpnSettings -Name 'A|B' -Server 'v' -Protocol 'SSTP' -Authentication 'EAP' | Should -Match "connection's name"
        Test-WmVpnSettings -Name 'Office' -Server 'vpn.example.com:443' -Protocol 'SSTP' -Authentication 'EAP' | Should -Match 'no port'
        Test-WmVpnSettings -Name 'Office' -Server '2001:db8::1' -Protocol 'IKEv2' -Authentication 'EAP' | Should -BeExactly ''
        Test-WmVpnSettings -Name 'Office' -Server 'v' -Protocol 'SSTP' -Authentication 'EAP' -DnsSuffix 'a b' | Should -Match 'DnsSuffix'
    }
}

Describe 'Set-WmVpnConnection' {
    BeforeEach {
        $script:conn = $null
        Mock Get-VpnConnection { $script:conn }
        Mock Add-VpnConnection { $script:conn = [pscustomobject]@{ Name = $Name; Routes = @() } }
        Mock Set-VpnConnection { }
        Mock Add-VpnConnectionRoute { $script:conn.Routes = @($script:conn.Routes) + [pscustomobject]@{ DestinationPrefix = $DestinationPrefix } }
        Mock Remove-VpnConnectionRoute { $script:conn.Routes = @($script:conn.Routes | Where-Object { $_.DestinationPrefix -ne $DestinationPrefix }) }
    }
    It 'adds the connection for every user with its routes, then updates it and makes its routes those given' {
        Set-WmVpnConnection -Name 'Office' -Server 'v' -Protocol 'L2TP' -Authentication 'MSChapv2' -Psk 'k3y' -SplitTunneling -Routes '10.0.0.0/8;192.168.1.0/24' -Remember
        Should -Invoke Add-VpnConnection -Times 1 -Exactly -ParameterFilter {
            $AllUserConnection -and $TunnelType -eq 'L2tp' -and $L2tpPsk -eq 'k3y' -and $SplitTunneling -and $RememberCredential -and $Force -and $EncryptionLevel -eq 'Required' }
        @($script:conn.Routes.DestinationPrefix) | Should -Be @('10.0.0.0/8', '192.168.1.0/24')
        Set-WmVpnConnection -Name 'Office' -Server 'v2' -Protocol 'IKEv2' -Authentication 'EAP' -Routes '192.168.1.0/24;172.16.0.0/12'
        Should -Invoke Set-VpnConnection -Times 1 -Exactly -ParameterFilter { $ServerAddress -eq 'v2' -and $TunnelType -eq 'Ikev2' -and -not $L2tpPsk -and -not $SplitTunneling }
        @($script:conn.Routes.DestinationPrefix) | Should -Be @('192.168.1.0/24', '172.16.0.0/12')
        Should -Invoke Set-VpnConnection -Times 1 -Exactly -ParameterFilter { $DnsSuffix -is [string] -and $DnsSuffix -eq '' }
    }
    It 'takes a connection without routes for none, and a route listed twice once' {
        $script:conn = [pscustomobject]@{ Name = 'Office'; Routes = $null }
        Set-WmVpnConnection -Name 'Office' -Server 'v' -Protocol 'SSTP' -Authentication 'EAP' -Routes '10.0.0.0/8;10.0.0.0/8'
        Should -Invoke Remove-VpnConnectionRoute -Times 0 -Exactly
        Should -Invoke Add-VpnConnectionRoute -Times 1 -Exactly
    }
}

Describe 'Remove-WmProfile (VPN)' {
    BeforeAll { function Remove-VpnConnection { param([switch]$AllUserConnection, [string]$Name, [switch]$Force) } }
    It "removes the connection for every user, and nothing when there's none" {
        Mock Get-VpnConnection { [pscustomobject]@{ Name = $Name } }
        Mock Remove-VpnConnection { }
        Remove-WmProfile -Kind vpn -Name 'Office'
        Should -Invoke Remove-VpnConnection -Times 1 -Exactly -ParameterFilter { $AllUserConnection -and $Name -eq 'Office' -and $Force }
        Mock Get-VpnConnection { }
        Remove-WmProfile -Kind vpn -Name 'Office'
        Should -Invoke Remove-VpnConnection -Times 1 -Exactly
    }
}
