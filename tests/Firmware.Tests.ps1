# Tests for the makers' catalogs' reading on the computer (agent/internal/winagent/firmware.ps1, built into
# wmanager-agent; v1.4, part 33a), WMI, the registry, Windows' signature check and expand.exe stood in for: Windows' own
# are the VM test's. To run (Pester 5):
#   Invoke-Pester .\tests\Firmware.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'agent\internal\winagent\firmware.ps1')
    # A signature as Get-AuthenticodeSignature gives it: its status and its signer's certificate, its subject's name
    # and organization (its issuer's name another)
    function script:Signature([string]$Status, [string]$Signer, [string]$Org = $Signer) {
        $cert = [pscustomobject]@{ Name = $Signer; Subject = "CN=$Signer, OU=Code Signing, O=$Org, L=Palo Alto, C=US" }
        $cert | Add-Member -MemberType ScriptMethod -Name GetNameInfo -Value {
            param($type, $issuer)
            if ($issuer) { 'DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1' }
            elseif ([string]$type -eq 'SimpleName') { $this.Name }
            else { 'another name' }
        }
        [pscustomobject]@{ Status = $Status; SignerCertificate = $cert }
    }
}

Describe 'Read-WmComputer' {
    BeforeEach {
        $script:ec = @(1, 13)
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_ComputerSystem' } {
            [pscustomobject]@{ Manufacturer = 'LENOVO '; Model = '20AN00C1MS'; SystemSKUNumber = 'LENOVO_MT_20AN' }
        }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_BIOS' } {
            [pscustomobject]@{ SMBIOSBIOSVersion = 'GLET99WW (2.53 )'; EmbeddedControllerMajorVersion = $script:ec[0]; EmbeddedControllerMinorVersion = $script:ec[1] }
        }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_BaseBoard' } {
            [pscustomobject]@{ Product = '20AN00C1MS' }, [pscustomobject]@{ Product = 'second' }
        }
        Mock Get-ItemProperty { [pscustomobject]@{ CurrentBuildNumber = '26100'; EditionID = 'Professional'; DisplayVersion = '24H2' } }
    }

    It 'reads what the catalogs are matched with' {
        $c = Read-WmComputer
        $c.manufacturer | Should -Be 'LENOVO'
        $c.model | Should -Be '20AN00C1MS'
        $c.sku | Should -Be 'LENOVO_MT_20AN'
        $c.board | Should -Be '20AN00C1MS'
        $c.bios | Should -Be 'GLET99WW (2.53 )'
        $c.ec | Should -Be '1.13'
        $c.build | Should -Be '26100'
        $c.edition | Should -Be 'Professional'
        $c.version | Should -Be '24H2'
        $c.lang | Should -Match '^[a-z]{2,3}$'
        $c.bits | Should -BeIn @(32, 64)
        # as the agent reads it
        ConvertTo-Json -InputObject $c -Compress | Should -Match '"ec":"1.13"'
    }

    It 'gives no embedded controller when the SMBIOS says it has none (255)' {
        $script:ec = @(255, 255)
        (Read-WmComputer).ec | Should -Be ''
        $script:ec = @($null, $null)
        (Read-WmComputer).ec | Should -Be ''
    }
}

Describe 'Expand-WmCabinet' {
    BeforeEach {
        $script:expanded = @()
        Mock Invoke-WmExpand { $script:expanded += "$Cabinet>$Destination"; [pscustomobject]@{ Output = 'ok'; ExitCode = 0 } }
    }

    It 'unpacks a cabinet signed by its maker' {
        Mock Get-AuthenticodeSignature { Signature 'Valid' 'HP Inc.' }
        Expand-WmCabinet -Cabinet 'C:\f\catalog.cab' -Destination 'C:\f\unpacked' -Signers @('HP Inc.')
        $script:expanded | Should -Be @('C:\f\catalog.cab>C:\f\unpacked')
    }

    It 'takes any of the names, in any case' {
        Mock Get-AuthenticodeSignature { Signature 'Valid' 'DELL INC.' }
        Expand-WmCabinet -Cabinet 'c.cab' -Destination 'd' -Signers @('Dell Technologies Inc.', 'Dell Inc.')
        $script:expanded.Count | Should -Be 1
    }

    It 'refuses a cabinet whose signature fails Windows'' check' {
        Mock Get-AuthenticodeSignature { Signature 'HashMismatch' 'HP Inc.' }
        { Expand-WmCabinet -Cabinet 'c.cab' -Destination 'd' -Signers @('HP Inc.') } | Should -Throw "*signature: HashMismatch*"
        $script:expanded.Count | Should -Be 0
    }

    It 'refuses a certificate of the name of its maker but of another organization' {
        Mock Get-AuthenticodeSignature { Signature 'Valid' 'HP Inc.' 'Contoso Ltd.' }
        { Expand-WmCabinet -Cabinet 'c.cab' -Destination 'd' -Signers @('HP Inc.') } | Should -Throw "*signed by HP Inc. (Contoso Ltd.), not its maker*"
        $script:expanded.Count | Should -Be 0
    }

    It 'reads Dell''s certificate as Windows gives it' {
        $script:sig = Signature 'Valid' 'Dell Technologies Inc.'
        $script:sig.SignerCertificate.Subject = 'CN=Dell Technologies Inc., OU=DUP Client Creation Service, O=Dell Technologies Inc., L=Round Rock, S=Texas, C=US'
        Mock Get-AuthenticodeSignature { $script:sig }
        Expand-WmCabinet -Cabinet 'c.cab' -Destination 'd' -Signers @('Dell Technologies Inc.', 'Dell Inc.')
        $script:expanded.Count | Should -Be 1
    }

    It 'reads an organization quoted' {
        $script:sig = Signature 'Valid' 'Dell Inc.'
        $script:sig.SignerCertificate.Subject = 'CN=Dell Inc., O="Dell Inc.", C=US'
        Mock Get-AuthenticodeSignature { $script:sig }
        Expand-WmCabinet -Cabinet 'c.cab' -Destination 'd' -Signers @('Dell Inc.')
        $script:expanded.Count | Should -Be 1
    }

    It 'refuses a cabinet signed by another' {
        Mock Get-AuthenticodeSignature { Signature 'Valid' 'Contoso Ltd.' }
        { Expand-WmCabinet -Cabinet 'c.cab' -Destination 'd' -Signers @('HP Inc.') } | Should -Throw "*signed by Contoso Ltd. (Contoso Ltd.), not its maker*"
        $script:expanded.Count | Should -Be 0
    }

    It 'says when expand.exe fails' {
        Mock Get-AuthenticodeSignature { Signature 'Valid' 'HP Inc.' }
        Mock Invoke-WmExpand { [pscustomobject]@{ Output = 'Can''t open input file'; ExitCode = 1 } }
        { Expand-WmCabinet -Cabinet 'c.cab' -Destination 'd' -Signers @('HP Inc.') } | Should -Throw "*expand.exe: 1: Can't open input file*"
    }
}

Describe 'Assert-WmSigned' {
    It 'takes a BIOS file signed by its maker (v1.4, part 33d-1), naming it when it isn''t' {
        $script:sig = Signature 'Valid' 'Lenovo'
        $script:sig.SignerCertificate.Subject = 'CN=Lenovo, O=Lenovo, L=Morrisville, S=North Carolina, C=US'
        Mock Get-AuthenticodeSignature { $script:sig }
        { Assert-WmSigned -File 'C:\a\gluj44us.exe' -Signers @('Lenovo') -What 'gluj44us.exe' } | Should -Not -Throw
        Mock Get-AuthenticodeSignature { Signature 'NotSigned' 'Lenovo' }
        { Assert-WmSigned -File 'C:\a\gluj44us.exe' -Signers @('Lenovo') -What 'gluj44us.exe' } | Should -Throw "gluj44us.exe's signature: NotSigned"
        Mock Get-AuthenticodeSignature { Signature 'Valid' 'Lenovo Fan Club' 'Lenovo' }
        { Assert-WmSigned -File 'C:\a\gluj44us.exe' -Signers @('Lenovo') -What 'gluj44us.exe' } | Should -Throw "gluj44us.exe is signed by Lenovo Fan Club (Lenovo), not its maker"
        Mock Get-AuthenticodeSignature { Signature 'Valid' 'HP Inc.' }
        { Assert-WmSigned -File 'sp1.exe' -Signers @('HP Inc.') } | Should -Not -Throw
        { Assert-WmSigned -File 'sp1.exe' -Signers @('Dell Inc.') } | Should -Throw "the file is signed by HP Inc. (HP Inc.), not its maker"
    }
}
