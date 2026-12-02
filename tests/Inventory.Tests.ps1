# Tests for the inventory (lib\Inventory.ps1). To run (Pester 5):
#   Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser
#   Invoke-Pester .\tests

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\Inventory.ps1')
    Initialize-WmLanguage -Lang 'en'
}

Describe 'Compare-WmVersion' {
    It 'compares the numbers part by part, then the text' {
        Compare-WmVersion '1.10' '1.9' | Should -Be 1
        Compare-WmVersion '24.08' '24.08' | Should -Be 0
        Compare-WmVersion '24.8' '24.08' | Should -Be 0
        Compare-WmVersion '1.2' '1.2.1' | Should -Be -1
        Compare-WmVersion '131.0.6778.86' '131.0.6778.109' | Should -Be -1
        Compare-WmVersion '2.0b' '2.0a' | Should -Be 1
        Compare-WmVersion '99999999999999999999.1' '99999999999999999999.2' | Should -Be -1
        Compare-WmVersion ('9' * 39) ('1' + '0' * 39) | Should -Be -1
        Compare-WmVersion ('0' * 5 + '12') '9' | Should -Be 1
    }
}

Describe 'ConvertTo-WmProgramList' {
    It 'keys the programs by name, without the system''s components and updates' {
        $list = ConvertTo-WmProgramList -Entries @(
            [pscustomobject]@{ DisplayName = '7-Zip 24.08 (x64)'; DisplayVersion = '24.08'; Publisher = 'Igor Pavlov ' },
            [pscustomobject]@{ DisplayName = 'Hidden'; DisplayVersion = '1'; SystemComponent = 1 },
            [pscustomobject]@{ DisplayName = 'An update'; DisplayVersion = '1'; ParentKeyName = 'Office' },
            [pscustomobject]@{ DisplayName = 'A hotfix'; DisplayVersion = '1'; ReleaseType = 'Security Update' },
            [pscustomobject]@{ DisplayName = ''; DisplayVersion = '1' },
            [pscustomobject]@{ DisplayName = 'Mozilla Firefox'; DisplayVersion = '133.0.3' },
            [pscustomobject]@{ DisplayName = 'Mozilla Firefox'; DisplayVersion = '128.5.1' },
            [pscustomobject]@{ DisplayName = 'No version' }
        )
        @($list.Keys) | Should -Be @('7-Zip 24.08 (x64)', 'Mozilla Firefox', 'No version')
        $list['7-Zip 24.08 (x64)'].version | Should -Be '24.08'
        $list['7-Zip 24.08 (x64)'].publisher | Should -Be 'Igor Pavlov'
        $list['Mozilla Firefox'].version | Should -Be '128.5.1'
        $list['Mozilla Firefox'].count | Should -Be 2
        $list['No version'].version | Should -BeNullOrEmpty
    }
}

Describe 'Get-WmInventory' {
    It 'reports what it can, and each section it can''t in errors' {
        Mock Get-WmLastUser { 'AzureAD\JanKowalski' }
        Mock Get-WmLocalAdmins { throw 'no ADSI here' }
        $r = Get-WmInventory
        $r.version | Should -Be 1
        $r.at | Should -Match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$'
        $r.inventory.last_user | Should -Be 'AzureAD\JanKowalski'
        $r.errors.local_admins | Should -Be 'no ADSI here'
        $r.inventory.Contains('local_admins') | Should -BeFalse
        # The report as JSON: objects, so each value has a path
        $json = $r | ConvertTo-Json -Depth 8 -Compress
        ($json | ConvertFrom-Json).inventory.last_user | Should -Be 'AzureAD\JanKowalski'
    }

    It 'takes an error a command only writes as its section''s, not as empty or false values' {
        $saved = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'   # as the jobs task has it
            if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) { function global:Get-CimInstance { } }   # not on Linux
            Mock Get-CimInstance { Write-Error 'WMI hiccup' }
            Mock Get-WmLastUser { 'jan' }
            $r = Get-WmInventory
            foreach ($section in @('system', 'disks', 'bitlocker')) {
                $r.errors[$section] | Should -Match 'WMI hiccup' -Because $section
                $r.inventory.Contains($section) | Should -BeFalse -Because $section
            }
            $r.inventory.last_user | Should -Be 'jan'
        } finally { $ErrorActionPreference = $saved }
    }

    It 'reports Windows'' activation and the computer''s certificates, by thumbprint, with their expiry' {
        # Not on Linux: a stand-in with the parameters the mock filters on (a test before may have left one without)
        if (-not (Get-Command Get-CimInstance -CommandType Cmdlet -ErrorAction SilentlyContinue)) {
            function global:Get-CimInstance { param($ClassName, $Filter, $Namespace) }
        }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'SoftwareLicensingProduct' } {
            [pscustomobject]@{ LicenseStatus = 5; ProductKeyChannel = 'Retail'; Name = 'Windows(R), Professional edition' }
            [pscustomobject]@{ LicenseStatus = 1; ProductKeyChannel = 'OEM:DM'; Name = 'Windows(R), Professional edition' }
        }
        Mock Get-ChildItem -ParameterFilter { $LiteralPath -eq 'Cert:\LocalMachine\My' } {
            [pscustomobject]@{ Thumbprint = 'BB'; Subject = 'CN=later'; Issuer = 'CN=CA'; NotAfter = [datetime]::new(2027, 6, 1, 0, 0, 0, [DateTimeKind]::Utc) }
            [pscustomobject]@{ Thumbprint = 'AA'; Subject = 'CN=vpn'; Issuer = 'CN=CA'; NotAfter = [datetime]::new(2026, 12, 20, 0, 0, 0, [DateTimeKind]::Utc) }
        }
        Mock Get-WmLastUser { 'jan' }
        $r = Get-WmInventory
        $r.inventory.activation.licensed | Should -BeTrue
        $r.inventory.activation.channel | Should -Be 'OEM:DM'
        @($r.inventory.certificates.Keys) | Should -Be @('AA', 'BB')
        $r.inventory.certificates['AA'].subject | Should -Be 'CN=vpn'
        $r.inventory.certificates['AA'].not_after | Should -Be '2026-12-20T00:00:00Z'
        # None found: an error of the section, not "not licensed"
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'SoftwareLicensingProduct' } { }
        $r = Get-WmInventory
        $r.errors.activation | Should -Match 'no licence of Windows'
        $r.inventory.Contains('activation') | Should -BeFalse
    }

    It 'reads the programs of the users signed in, and tells the others for the server to keep' {
        Mock Get-WmProgramEntries { [pscustomobject]@{ DisplayName = 'Machine'; DisplayVersion = '1' } }
        Mock Get-WmUserProgramEntries {
            [pscustomobject]@{ Profiles = [ordered]@{ 'C:\Users\anna' = @([pscustomobject]@{ DisplayName = 'Zoom'; DisplayVersion = '6.2' }) }
                               NotRead = @('C:\Users\jan') }
        }
        $r = Get-WmInventory
        $r.inventory.programs.Machine.version | Should -Be '1'
        $r.inventory.user_programs['C:\Users\anna'].Zoom.version | Should -Be '6.2'
        $r.inventory.user_programs.Contains('C:\Users\jan') | Should -BeFalse
        $r.errors['user_programs/C:\Users\jan'] | Should -Match 'not signed in'
        $r.errors.Contains('user_programs') | Should -BeFalse
    }

    It 'cuts a program''s name to 250 bytes' {
        $list = ConvertTo-WmProgramList -Entries @([pscustomobject]@{ DisplayName = ([string][char]0x6F22) * 120; DisplayVersion = '1' })
        [Text.Encoding]::UTF8.GetByteCount(@($list.Keys)[0]) | Should -BeLessOrEqual 250
    }
}

Describe 'Invoke-WmInventory' {
    BeforeEach {
        $script:WmInventoryFile = Join-Path $TestDrive 'state\inventory.json'
        Remove-Item -LiteralPath $script:WmInventoryFile -ErrorAction SilentlyContinue
        Mock Get-WmInventory { [ordered]@{ version = 1; at = '2026-11-30T12:00:00Z'; inventory = [ordered]@{ last_user = 'jan' }; now = [ordered]@{}; errors = [ordered]@{ programs = 'denied'; 'user_programs/C:\Users\jan' = 'not signed in' } } }
        $script:log = New-Object System.Collections.Generic.List[string]
        Mock Write-WmLog { [void]$script:log.Add((Get-WmText -Key $Key -Arguments $Arguments -English)) }
    }

    It 'writes the report whole for the agent, once a day' {
        Mock Test-WmAgentMode { $true }
        Invoke-WmInventory -Hours 20 | Should -BeTrue
        ([IO.File]::ReadAllText($script:WmInventoryFile) | ConvertFrom-Json).inventory.last_user | Should -Be 'jan'
        Test-Path -LiteralPath "$($script:WmInventoryFile).tmp" | Should -BeFalse
        $script:log | Should -Contain "The inventory couldn't read programs: denied"
        @($script:log | Where-Object { $_ -like '*user_programs*' }).Count | Should -Be 0   # a profile not signed in: no warning
        Invoke-WmInventory -Hours 20 | Should -BeFalse
        (Get-Item -LiteralPath $script:WmInventoryFile).LastWriteTime = (Get-Date).AddHours(-21)
        Invoke-WmInventory -Hours 20 | Should -BeTrue
        Should -Invoke Get-WmInventory -Times 2 -Exactly
    }

    It 'writes none without the agent' {
        Mock Test-WmAgentMode { $false }
        Invoke-WmInventory -Hours 20 | Should -BeFalse
        Test-Path -LiteralPath $script:WmInventoryFile | Should -BeFalse
    }
}

Describe 'Get-WmPackageInventory' {
    It 'gives the Chocolatey packages by id, sorted; refuses Chocolatey older than 2 (its list is its feed)' {
        Mock Get-WmChocoVersion { [version]'2.4' }
        Mock Get-WmInstalledPackages { @{ 'vlc' = '3.0.21'; '7zip' = '24.08'; 'chocolatey' = '2.4.1' } }
        $p = Get-WmPackageInventory
        @($p.Keys) | Should -Be @('7zip', 'chocolatey', 'vlc')
        $p.vlc | Should -Be '3.0.21'
        Mock Get-WmChocoVersion { [version]'1.4' }
        { Get-WmPackageInventory } | Should -Throw '*Chocolatey 2*'
        Mock Get-WmChocoVersion { $null }
        { Get-WmPackageInventory } | Should -Throw '*Chocolatey 2*'
    }
}
