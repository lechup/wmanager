# Tests for OpenVPN configurations (lib\OpenVpn.ps1, the library's vpn-openvpn item). To run (Pester 5):
#   Invoke-Pester .\tests\OpenVpn.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\OpenVpn.ps1')
    $client = "client`r`ndev tun`r`nremote vpn.example.com 1194 udp`r`nauth-user-pass`r`n<ca>`r`n-----BEGIN CERTIFICATE-----`r`n</ca>`r`n`r`n"
}

Describe 'Test-WmOpenVpnSettings' {
    It 'takes a client configuration with its certificates inline, and says what is wrong' {
        Test-WmOpenVpnSettings -Name 'office' -Mode 'auto' -Config $client -LoginUser 'u' -LoginPassword 'p' | Should -BeExactly ''
        Test-WmOpenVpnSettings -Name 'office' -Mode 'user' -Config $client | Should -BeExactly ''
        Test-WmOpenVpnSettings -Name 'office vpn' -Mode 'auto' -Config $client | Should -Match "configuration's name"
        Test-WmOpenVpnSettings -Name 'office' -Mode 'always' -Config $client | Should -Match 'Mode must be'
        Test-WmOpenVpnSettings -Name 'office' -Mode 'user' -Config $client -LoginUser 'u' -LoginPassword 'p' | Should -Match 'Mode auto only'
        Test-WmOpenVpnSettings -Name 'office' -Mode 'auto' -Config $client -LoginUser 'u' | Should -Match 'both'
        Test-WmOpenVpnSettings -Name 'office' -Mode 'auto' -Config "dev tun`r`n" | Should -Match 'no client configuration'
        Test-WmOpenVpnSettings -Name 'office' -Mode 'auto' -Config ($client + "ca ca.crt`r`n") | Should -Match 'names a file for ca'
        Test-WmOpenVpnSettings -Name 'office' -Mode 'auto' -Config ($client + "tls-auth ta.key 1`r`n") | Should -Match 'tls-auth'
        Test-WmOpenVpnSettings -Name 'office' -Mode 'user' -Config ($client + "tls-crypt [inline]`r`n") | Should -BeExactly ''
        Test-WmOpenVpnSettings -Name 'office' -Mode 'auto' -Config ($client + "crl-verify crl.pem`r`n") | Should -Match 'crl-verify'
        Test-WmOpenVpnSettings -Name 'office' -Mode 'auto' -Config $client | Should -Match 'asks a login'
        Test-WmOpenVpnSettings -Name 'office' -Mode 'auto' -Config ($client + "<auth-user-pass>`r`nu`r`np`r`n</auth-user-pass>`r`n") | Should -BeExactly ''
    }
}

Describe 'New-WmOpenVpnConfig' {
    It "with a login, replaces its own auth-user-pass (a line, an inline block) by one naming the login's file; else keeps it" {
        $c = New-WmOpenVpnConfig -Config $client -AuthFile 'C:\ProgramData\wmanager\state\openvpn\office.auth'
        $c | Should -Not -Match '(?m)^auth-user-pass\r?$'
        $c | Should -Match '(?m)^auth-user-pass "C:\\\\ProgramData\\\\wmanager\\\\state\\\\openvpn\\\\office.auth"\r$'
        $c | Should -Match '^client\r\n'
        $c.EndsWith("office.auth`"`r`n") | Should -BeTrue
        $c = New-WmOpenVpnConfig -Config $client   # Mode user: OpenVPN GUI asks the person
        $c | Should -Match '(?m)^auth-user-pass\r$'
        $c.EndsWith("</ca>`r`n") | Should -BeTrue
        $c = New-WmOpenVpnConfig -Config ($client + "<auth-user-pass>`r`nu`r`np`r`n</auth-user-pass>`r`n") -AuthFile 'C:\x.auth'
        $c | Should -Not -Match '<auth-user-pass>'
        @([regex]::Matches($c, 'auth-user-pass')).Count | Should -Be 1
    }
}
