# Tests for the Wi-Fi profiles (lib\Wifi.ps1, the library's wifi item). To run (Pester 5):
#   Invoke-Pester .\tests\Wifi.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\Wifi.ps1')
    $thumb = 'A1B2C3D4E5F60718293A4B5C6D7E8F9012345678'
    function Read-Profile { param([string]$Xml) $x = [xml]$Xml; $x.WLANProfile }
}

Describe 'Test-WmWifiSettings' {
    It 'takes what Windows takes, and says what is wrong' {
        Test-WmWifiSettings -Ssid 'Office' -Security 'WPA2-Personal' -Password 'correct horse' | Should -BeExactly ''
        Test-WmWifiSettings -Ssid ('ą' * 16) -Security 'WPA3-Personal' -Password '12345678' | Should -BeExactly ''
        Test-WmWifiSettings -Ssid ('ą' * 17) -Security 'WPA2-Personal' -Password '12345678' | Should -Match '1 to 32 bytes \(it is 34\)'
        Test-WmWifiSettings -Ssid '' -Security 'WPA2-Personal' -Password '12345678' | Should -Match '1 to 32'
        Test-WmWifiSettings -Ssid 'Office' -Security 'WEP' -Password '12345678' | Should -Match 'Security must be'
        Test-WmWifiSettings -Ssid 'Office' -Security 'WPA2-Personal' -Password '1234567' | Should -Match '8 to 63'
        Test-WmWifiSettings -Ssid 'Office' -Security 'WPA2-Personal' -Password ('x' * 64) | Should -Match '8 to 63'
        Test-WmWifiSettings -Ssid 'Office' -Security 'WPA2-Personal' -Password 'hasło-ąę1' | Should -Match 'ASCII'
        Test-WmWifiSettings -Ssid 'Office' -Security 'WPA2-Enterprise' -Eap 'PEAP' -SignIn 'user' -ServerNames 'radius.example.com' -RootThumbprint $thumb |
            Should -BeExactly ''
        Test-WmWifiSettings -Ssid 'Office' -Security 'WPA3-Enterprise' -Eap 'TTLS' -ServerNames 'r' -RootThumbprint $thumb | Should -Match 'PEAP or TLS'
        Test-WmWifiSettings -Ssid 'Office' -Security 'WPA2-Enterprise' -Eap 'PEAP' -SignIn 'both' -ServerNames 'r' -RootThumbprint $thumb | Should -Match 'user, computer or login'
        Test-WmWifiSettings -Ssid 'Office' -Security 'WPA2-Enterprise' -Eap 'TLS' -ServerNames ' ' -RootThumbprint $thumb | Should -Match 'ServerNames'
        Test-WmWifiSettings -Ssid 'Office' -Security 'WPA2-Enterprise' -Eap 'TLS' -ServerNames 'r' -RootThumbprint '' | Should -Match 'root certificate'
    }
}

Describe 'New-WmWifiProfileXml' {
    It 'makes a Personal network: its name as text and hex, the password escaped, WPA3 as SAE' {
        $p = Read-Profile (New-WmWifiProfileXml -Ssid 'Café & <Co>' -Security 'WPA2-Personal' -Password 'p<a>&"ss''w0rd')
        $p.name | Should -BeExactly 'Café & <Co>'
        $p.SSIDConfig.SSID.name | Should -BeExactly 'Café & <Co>'
        $p.SSIDConfig.SSID.hex | Should -BeExactly '436166C3A92026203C436F3E'
        $p.SSIDConfig.nonBroadcast | Should -BeExactly 'false'
        $p.connectionMode | Should -BeExactly 'auto'
        $p.MSM.security.authEncryption.authentication | Should -BeExactly 'WPA2PSK'
        $p.MSM.security.authEncryption.useOneX | Should -BeExactly 'false'
        $p.MSM.security.sharedKey.keyMaterial | Should -BeExactly 'p<a>&"ss''w0rd'
        $p = Read-Profile (New-WmWifiProfileXml -Ssid 'Hidden' -Security 'WPA3-Personal' -Password '12345678' -Hidden -Manual)
        $p.MSM.security.authEncryption.authentication | Should -BeExactly 'WPA3SAE'
        $p.SSIDConfig.nonBroadcast | Should -BeExactly 'true'
        $p.connectionMode | Should -BeExactly 'manual'
    }
    It 'makes an Enterprise network: PEAP with the Windows sign-in, or TLS with the computer, the server checked' {
        $x = [xml](New-WmWifiProfileXml -Ssid 'Corp' -Security 'WPA2-Enterprise' -Eap 'PEAP' -SignIn 'user' -ServerNames 'radius.example.com; nps.example.com' -RootThumbprint $thumb)
        $p = $x.WLANProfile
        $p.MSM.security.authEncryption.authentication | Should -BeExactly 'WPA2'
        $p.MSM.security.authEncryption.useOneX | Should -BeExactly 'true'
        $p.MSM.security.sharedKey | Should -BeNullOrEmpty
        $p.MSM.security.OneX.authMode | Should -BeExactly 'user'
        $text = $x.OuterXml
        $text | Should -Match '<ServerNames>radius.example.com;nps.example.com</ServerNames>'
        $text | Should -Match '<TrustedRootCA>a1 b2 c3 d4 e5 f6 07 18 29 3a 4b 5c 6d 7e 8f 90 12 34 56 78</TrustedRootCA>'
        $text | Should -Match '<UseWinLogonCredentials>true</UseWinLogonCredentials>'
        $text | Should -Match '<DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation>'
        $text | Should -Match 'EapCommon">25</Type>'
        $p = Read-Profile (New-WmWifiProfileXml -Ssid 'Corp' -Security 'WPA2-Enterprise' -Eap 'PEAP' -SignIn 'computer' -ServerNames 'r' -RootThumbprint $thumb)
        $p.MSM.security.OneX.authMode | Should -BeExactly 'machine'
        $x = [xml](New-WmWifiProfileXml -Ssid 'Corp' -Security 'WPA3-Enterprise' -Eap 'TLS' -ServerNames 'r' -RootThumbprint $thumb)
        $x.WLANProfile.MSM.security.authEncryption.authentication | Should -BeExactly 'WPA3ENT'
        $x.WLANProfile.MSM.security.OneX.authMode | Should -BeExactly 'machine'
        $x.OuterXml | Should -Match 'EapCommon">13</Type>'
        $x.OuterXml | Should -Match '<SimpleCertSelection>true</SimpleCertSelection>'
    }
}

Describe "PEAP's login from secrets" {
    It 'takes the Windows sign-in off the profile, and makes the login escaped, a domain apart' {
        $p = Read-Profile (New-WmWifiProfileXml -Ssid 'Corp' -Security 'WPA2-Enterprise' -Eap 'PEAP' -SignIn 'login' -ServerNames 'r' -RootThumbprint $thumb)
        $p.MSM.security.OneX.authMode | Should -BeExactly 'user'
        $p.OuterXml | Should -Match '<UseWinLogonCredentials>false</UseWinLogonCredentials>'
        Test-WmWifiSettings -Ssid 'Corp' -Security 'WPA2-Enterprise' -Eap 'PEAP' -SignIn 'login' -ServerNames 'r' -RootThumbprint $thumb -LoginUser 'u' -LoginPassword 'p' |
            Should -BeExactly ''
        Test-WmWifiSettings -Ssid 'Corp' -Security 'WPA2-Enterprise' -Eap 'PEAP' -SignIn 'login' -ServerNames 'r' -RootThumbprint $thumb -LoginUser 'u' |
            Should -Match "PEAP's login needs"
        $x = [xml](New-WmWifiLoginXml -User 'CORP\anna' -Password 'p<&>"''w')
        $ns = New-Object Xml.XmlNamespaceManager $x.NameTable
        $ns.AddNamespace('m', 'http://www.microsoft.com/provisioning/MsChapV2UserPropertiesV1')
        $x.SelectSingleNode('//m:Username', $ns).InnerText | Should -BeExactly 'anna'
        $x.SelectSingleNode('//m:LogonDomain', $ns).InnerText | Should -BeExactly 'CORP'
        $x.SelectSingleNode('//m:Password', $ns).InnerText | Should -BeExactly 'p<&>"''w'
        $x = [xml](New-WmWifiLoginXml -User 'anna@corp.example' -Password 'x')
        $x.SelectSingleNode('//m:Username', $ns).InnerText | Should -BeExactly 'anna@corp.example'
        $x.SelectSingleNode('//m:LogonDomain', $ns).InnerText | Should -BeExactly ''
    }
}
