# Tests for WireGuard tunnels (lib\WireGuard.ps1, the library's vpn-wireguard item). To run (Pester 5):
#   Invoke-Pester .\tests\WireGuard.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\WireGuard.ps1')
    $server = 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg='
}

Describe 'Get-WmWireGuardAddress' {
    It "finds this computer's address in the list, regardless of case" {
        $list = 'PC-01=10.8.0.2/32; pc-02 = 10.8.0.3/32, fd00::3/128 ;PC-03='
        Get-WmWireGuardAddress -Addresses $list -Computer 'PC-02' | Should -BeExactly '10.8.0.3/32, fd00::3/128'
        Get-WmWireGuardAddress -Addresses $list -Computer 'pc-01' | Should -BeExactly '10.8.0.2/32'
        Get-WmWireGuardAddress -Addresses $list -Computer 'PC-03' | Should -BeExactly ''
        Get-WmWireGuardAddress -Addresses 'PC-04=10.8.0.4/32 fd00::4/128' -Computer 'PC-04' | Should -BeExactly '10.8.0.4/32, fd00::4/128'
        Get-WmWireGuardAddress -Addresses '' -Computer 'PC-01' | Should -BeExactly ''
    }
}

Describe 'Test-WmWireGuardKey' {
    It 'takes a key only in canonical base64, as wg does' {
        Test-WmWireGuardKey $server | Should -BeTrue
        Test-WmWireGuardKey '//////////////////////////////////////////8=' | Should -BeTrue
        foreach ($bad in @('xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dh=', 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Da=',
                           'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg', "$server`n", " $server", '', $null)) {
            Test-WmWireGuardKey $bad | Should -BeFalse -Because "[$bad]"
        }
    }
}

Describe 'Test-WmWireGuardSettings' {
    It 'takes what WireGuard takes, and says what is wrong' {
        $ok = @{ Name = 'office'; PeerPublicKey = $server; Endpoint = 'vpn.example.com:51820'; AllowedIPs = '10.8.0.0/24, 192.168.1.0/24'; Dns = '10.8.0.1'; Keepalive = 25; Address = '10.8.0.2/32' }
        Test-WmWireGuardSettings @ok | Should -BeExactly ''
        $bad = @{ Name = 'office vpn' }, @{ PeerPublicKey = 'abc=' }, @{ PeerPublicKey = 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dh=' },
               @{ Endpoint = 'vpn.example.com' }, @{ Endpoint = 'v:70000' },
               @{ AllowedIPs = '10.8.0.0' }, @{ AllowedIPs = '' }, @{ AllowedIPs = '0.0.0.0/0' }, @{ AllowedIPs = '10.0.0.0/24/5' },
               @{ AllowedIPs = '0.0.0.0/00' }, @{ AllowedIPs = '0.0.0.0/0;10.0.0.0/8' }, @{ AllowedIPs = '::/0 10.0.0.0/8' },
               @{ Dns = 'dns!example' }, @{ Keepalive = 70000 }, @{ Address = '10.8.0.2' }, @{ Endpoint = 'v:0' }
        foreach ($b in $bad) {
            $p = $ok.Clone(); foreach ($k in $b.Keys) { $p[$k] = $b[$k] }
            Test-WmWireGuardSettings @p | Should -Not -BeNullOrEmpty -Because ($b | Out-String)
        }
        $p = $ok.Clone(); $p.Endpoint = '[2001:db8::1]:51820'; $p.Address = ''; $p.AllowedIPs = '0.0.0.0/1, 128.0.0.0/1'; $p.Dns = '10.8.0.1, corp.example.com'
        Test-WmWireGuardSettings @p | Should -BeExactly ''
        $p.AllowedIPs = '::/0'
        Test-WmWireGuardSettings @p | Should -Match 'kill switch'
    }
}

Describe 'New-WmWireGuardConfig' {
    It "writes the tunnel's file: the computer's key and address, the server, the optional lines only when given" {
        $c = New-WmWireGuardConfig -PrivateKey 'cGrivate+key/ofthecomputer00000000000000000=' -Address '10.8.0.2/32' -PeerPublicKey $server `
                                   -Endpoint 'vpn.example.com:51820' -AllowedIPs '10.8.0.0/24;192.168.1.0/24' -Keepalive 25 -Dns '10.8.0.1, 1.1.1.1'
        $c | Should -BeExactly ("[Interface]`r`nPrivateKey = cGrivate+key/ofthecomputer00000000000000000=`r`nAddress = 10.8.0.2/32`r`nDNS = 10.8.0.1, 1.1.1.1`r`n`r`n" +
                               "[Peer]`r`nPublicKey = $server`r`nEndpoint = vpn.example.com:51820`r`nAllowedIPs = 10.8.0.0/24, 192.168.1.0/24`r`nPersistentKeepalive = 25`r`n")
        $c = New-WmWireGuardConfig -PrivateKey 'k' -Address 'a' -PeerPublicKey 'p' -PresharedKey 'psk' -Endpoint 'e:1' -AllowedIPs '0.0.0.0/0'
        $c | Should -Match 'PresharedKey = psk'
        $c | Should -Not -Match 'DNS|PersistentKeepalive'
    }
}

Describe 'Set-WmWireGuardTunnel' {
    BeforeAll {
        $script:WmWireGuardDir = Join-Path $TestDrive 'wireguard'
        New-Item -ItemType Directory -Force $script:WmWireGuardDir | Out-Null
        function Restart-Service { [CmdletBinding()] param($Name, [switch]$Force) }
        function Get-Service { [CmdletBinding()] param([string]$Name) }   # none on Linux
    }
    It 'restarts a tunnel there, and says so when it stays stopped' {
        Mock Get-WmWireGuardService { [pscustomobject]@{ There = $true; Ours = $true } }
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Restart-Service { }
        Set-WmWireGuardTunnel -Name 'office' -Config "[Interface]`r`n"
        Should -Invoke Restart-Service -Times 1 -Exactly
        Get-Content (Join-Path $script:WmWireGuardDir 'office.conf') -Raw | Should -BeExactly "[Interface]`r`n"
        Mock Get-Service { [pscustomobject]@{ Status = 'Stopped' } }
        Mock Start-Sleep { }
        { Set-WmWireGuardTunnel -Name 'office' -Config "[Interface]`r`n" } | Should -Throw "*didn't start*"
    }
    It "leaves a tunnel of that name wmanager didn't make alone: refused, its service not restarted, no file written" {
        Mock Get-WmWireGuardService { [pscustomobject]@{ There = $true; Ours = $false } }
        Mock Restart-Service { }
        { Set-WmWireGuardTunnel -Name 'home' -Config "[Interface]`r`n" } | Should -Throw "*didn't make*"
        Should -Invoke Restart-Service -Times 0 -Exactly
        Join-Path $script:WmWireGuardDir 'home.conf' | Should -Not -Exist
    }
}

Describe 'Remove-WmWireGuardTunnel' {
    BeforeAll {
        $script:WmWireGuardDir = Join-Path $TestDrive 'wireguard-remove'
        New-Item -ItemType Directory -Force $script:WmWireGuardDir | Out-Null
    }
    It "uninstalls only wmanager's own tunnel; its file goes either way" {
        Mock Invoke-WmWireGuard { }
        Mock Get-WmWireGuardService { [pscustomobject]@{ There = $true; Ours = $false } }
        Set-Content (Join-Path $script:WmWireGuardDir 'office.conf') 'x'
        Remove-WmWireGuardTunnel -Name 'office'
        Should -Invoke Invoke-WmWireGuard -Times 0 -Exactly
        Join-Path $script:WmWireGuardDir 'office.conf' | Should -Not -Exist
        Mock Get-WmWireGuardService { [pscustomobject]@{ There = $true; Ours = $true } }
        Remove-WmWireGuardTunnel -Name 'office'
        Should -Invoke Invoke-WmWireGuard -Times 1 -Exactly -ParameterFilter { $Arguments[0] -eq '/uninstalltunnelservice' }
    }
}
