# Tests for the inventory (lib\Inventory.ps1). To run (Pester 5):
#   Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser
#   Invoke-Pester .\tests

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\Inventory.ps1')
    Initialize-WmLanguage -Lang 'en'

    # Runs $Script with this process's local time zone UTC+2 (Poland in summer), whatever the computer's: on a runner in
    # UTC a UTC time taken for a local one doesn't show. Get-Date is local time at UTC+2 too (DateTime.Now reads the
    # zone from Windows, not from the process's cache).
    function Invoke-InUtcPlusTwo {
        param([Parameter(Mandatory = $true)][scriptblock]$Script)
        $flags = [Reflection.BindingFlags]'NonPublic, Static, Instance'
        $cached = [TimeZoneInfo].GetField('s_cachedData', $flags).GetValue($null)
        $field = $cached.GetType().GetField('m_localTimeZone', $flags)                     # .NET Framework
        if (-not $field) { $field = $cached.GetType().GetField('_localTimeZone', $flags) }   # .NET (pwsh)
        $zone = [TimeZoneInfo]::CreateCustomTimeZone('wmanager-test', [TimeSpan]::FromHours(2), 'UTC+2 (test)', 'UTC+2 (test)')
        try {
            $field.SetValue($cached, $zone)
            if ([datetime]::new(2026, 7, 1, 10, 0, 0).ToUniversalTime().Hour -ne 8) { throw 'the time zone could not be set for the test' }
            Mock Get-Date { [datetime]::SpecifyKind([datetime]::UtcNow.AddHours(2), [DateTimeKind]::Local) }
            & $Script
        } finally {
            [TimeZoneInfo]::ClearCachedData()   # the computer's own again
        }
    }

    # An entry of Windows Update's history as the COM object gives it: its Date UTC, of kind Unspecified
    function New-HistoryEntry {
        param([datetime]$Date, [int]$Result, [string]$Title = 'KB5000001 cumulative update', [int]$Operation = 1)
        [pscustomobject]@{ Operation = $Operation; ResultCode = $Result; Title = $Title
                           Date = [datetime]::SpecifyKind($Date, [DateTimeKind]::Unspecified) }
    }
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

Describe 'ConvertTo-WmBitLockerDrive' {
    It 'names the drive''s kind, protection, conversion, method and protectors, by id' {
        $d = ConvertTo-WmBitLockerDrive -VolumeType 0 -Protection 1 -Conversion 1 -Method 7 -Protectors @(
            [pscustomobject]@{ Id = '{B}'; Kind = 3 },
            [pscustomobject]@{ Id = '{A}'; Kind = 1 }
        )
        $d.type | Should -Be 'system'
        $d.protection | Should -Be 'on'
        $d.status | Should -Be 'encrypted'
        $d.method | Should -Be 'xts-aes-256'
        @($d.protectors.Keys) | Should -Be @('{A}', '{B}')
        $d.protectors['{A}'] | Should -Be 'tpm'
        $d.protectors['{B}'] | Should -Be 'recovery password'
    }

    It 'keeps a drive without protectors (device encryption waiting) and a code it doesn''t know' {
        $d = ConvertTo-WmBitLockerDrive -VolumeType 1 -Protection 0 -Conversion 1 -Method 6
        $d.type | Should -Be 'fixed'
        $d.protection | Should -Be 'off'
        $d.method | Should -Be 'xts-aes-128'
        $d.protectors.Count | Should -Be 0
        (ConvertTo-WmBitLockerDrive -VolumeType 9 -Protection 0 -Conversion 0 -Method 42).method | Should -Be 'unknown (42)'
        (ConvertTo-WmBitLockerDrive -VolumeType 9 -Protection 0 -Conversion 0 -Method 0).type | Should -Be 'unknown (9)'
    }

    It 'leaves a value not read empty, not the first of its names' {
        $d = ConvertTo-WmBitLockerDrive -VolumeType 0 -Protection $null -Conversion $null -Method $null `
            -Protectors @([pscustomobject]@{ Id = '{A}'; Kind = $null })
        $d.protection | Should -BeNullOrEmpty
        $d.status | Should -BeNullOrEmpty
        $d.method | Should -BeNullOrEmpty
        $d.protectors['{A}'] | Should -BeNullOrEmpty
        (ConvertTo-WmBitLockerDrive -VolumeType 0 -Protection 0 -Conversion 0 -Method ([uint32]4294967295)).method | Should -Be 'unknown (4294967295)'
    }
}

Describe 'Get-WmLocalAccounts' {
    It 'tells each local account: enabled, its source, an administrator, one Windows makes, an employee''s, its password' {
        Mock Get-WmAdminSidList { @('S-1-5-21-1-2-3-500', 'S-1-5-21-1-2-3-1002') }
        Mock Get-LocalUser {
            [pscustomobject]@{ Name = 'Administrator'; Enabled = $false; PrincipalSource = 'Local'; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-500' }; Description = 'Built-in' }
            [pscustomobject]@{ Name = 'jkowalski'; Enabled = $true; PrincipalSource = 'Local'; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-1001' }; Description = 'wmanager:e:' + ('a' * 32) }
            [pscustomobject]@{ Name = 'anna'; Enabled = $true; PrincipalSource = 'MicrosoftAccount'; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-1002' }; Description = 'wmanager:e:' + ('B' * 32) }
        }
        Mock Read-WmAccountFlags { switch ($Name) { 'jkowalski' { 0x800221 } default { 0x201 } } }
        $a = Get-WmLocalAccounts
        @($a.Keys) | Should -Be @('Administrator', 'anna', 'jkowalski')
        $a.Administrator.builtin | Should -BeTrue
        $a.Administrator.admin | Should -BeTrue
        $a.Administrator.enabled | Should -BeFalse
        $a.Administrator.Contains('employee') | Should -BeFalse
        $a.jkowalski.employee | Should -Be ('a' * 32)
        $a.jkowalski.password_change | Should -BeTrue
        $a.jkowalski.password_required | Should -BeFalse
        $a.jkowalski.admin | Should -BeFalse
        $a.anna.source | Should -Be 'MicrosoftAccount'
        $a.anna.Contains('employee') | Should -BeFalse   # not the mark (upper case)
        $a.anna.password_change | Should -BeFalse
        $a.anna.password_required | Should -BeTrue
    }

    It 'leaves out an account it can''t read, in the errors, and the others past the most' {
        Mock Get-WmAdminSidList { @() }
        Mock Get-LocalUser {
            foreach ($n in @('b', 'a', 'c')) { [pscustomobject]@{ Name = $n; Enabled = $true; PrincipalSource = 'Local'; SID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-1001' }; Description = '' } }
        }
        Mock Read-WmAccountFlags { if ($Name -eq 'b') { throw 'ADSI' }; 0x201 }
        $errors = @{}
        $old = $script:WmMaxLocalAccounts
        try {
            $script:WmMaxLocalAccounts = 2
            $a = Get-WmLocalAccounts -Errors $errors
        } finally { $script:WmMaxLocalAccounts = $old }
        @($a.Keys) | Should -Be @('a')
        $errors['local_accounts/b'] | Should -Be 'ADSI'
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

    It 'reports the BIOS: its maker, version and date, and the computer''s kind' {
        if (-not (Get-Command Get-CimInstance -CommandType Cmdlet -ErrorAction SilentlyContinue)) {
            function global:Get-CimInstance { param($ClassName, $Filter, $Namespace) }
        }
        Mock Get-CimInstance { }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_BIOS' } {
            [pscustomobject]@{ Manufacturer = 'LENOVO '; SMBIOSBIOSVersion = 'GLET99WW (2.53 ) '; SerialNumber = 'X'
                               ReleaseDate = [datetime]::new(2019, 5, 21, 0, 0, 0, [DateTimeKind]::Utc).ToLocalTime() }
        }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_SystemEnclosure' } {
            [pscustomobject]@{ ChassisTypes = [uint16[]]@(10) }
        }
        $r = Get-WmInventory
        $r.inventory.bios.maker | Should -Be 'LENOVO'
        $r.inventory.bios.version | Should -Be 'GLET99WW (2.53 )'
        $r.inventory.bios.date | Should -Be '2019-05-21'
        $r.inventory.bios.chassis | Should -Be 'laptop'
        $r.errors.Contains('bios') | Should -BeFalse
    }

    It 'tells the computer''s kind by the first chassis type it knows' {
        Get-WmChassis @(1, 3) | Should -Be 'desktop'
        Get-WmChassis @(31) | Should -Be 'laptop'
        Get-WmChassis @(30) | Should -Be 'tablet'
        Get-WmChassis @(23) | Should -Be 'server'
        Get-WmChassis @(1) | Should -Be 'other'
        Get-WmChassis $null | Should -Be 'other'
    }

    It 'reports BitLocker by fixed drive with its protectors, never a key; a drive it can''t read as its own error' {
        # Not on Linux: stand-ins with the parameters the mocks filter on
        if (-not (Get-Command Get-CimInstance -CommandType Cmdlet -ErrorAction SilentlyContinue)) {
            function global:Get-CimInstance { param($ClassName, $Filter, $Namespace) }
        }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_EncryptableVolume' } {
            [pscustomobject]@{ DriveLetter = 'D:'; VolumeType = 1; ProtectionStatus = 0; ConversionStatus = 0 }
            [pscustomobject]@{ DriveLetter = 'C:'; VolumeType = 0; ProtectionStatus = 1; ConversionStatus = 1 }
            [pscustomobject]@{ DriveLetter = $null; VolumeType = 1; ProtectionStatus = 0; ConversionStatus = 0 }
            [pscustomobject]@{ DriveLetter = 'F:'; VolumeType = 2; ProtectionStatus = 1; ConversionStatus = 1 }   # a stick: left out
            [pscustomobject]@{ DriveLetter = 'E:'; VolumeType = 1; ProtectionStatus = 2; ConversionStatus = 1 }   # locked
        }
        Mock Invoke-WmCimMethod -ParameterFilter { $MethodName -eq 'GetEncryptionMethod' } {
            [pscustomobject]@{ ReturnValue = 0; EncryptionMethod = $(if ($InputObject.DriveLetter -eq 'C:') { 7 } else { 0 }) }
        }
        Mock Invoke-WmCimMethod -ParameterFilter { $MethodName -eq 'GetKeyProtectors' } {
            if ($InputObject.DriveLetter -eq 'E:') { return [pscustomobject]@{ ReturnValue = [uint32]2150694912; VolumeKeyProtectorID = $null } }
            [pscustomobject]@{ ReturnValue = 0; VolumeKeyProtectorID = $(if ($InputObject.DriveLetter -eq 'C:') { @('{TPM}', '{RP}') } else { $null }) }
        }
        Mock Invoke-WmCimMethod -ParameterFilter { $MethodName -eq 'GetKeyProtectorType' } {
            [pscustomobject]@{ ReturnValue = 0; KeyProtectorType = $(if ($Arguments.VolumeKeyProtectorID -eq '{TPM}') { 1 } else { 3 }) }
        }
        Mock Invoke-WmCimMethod -ParameterFilter { $MethodName -eq 'GetKeyProtectorNumericalPassword' } { throw 'the inventory must not read a key' }
        Mock Get-WmLastUser { 'jan' }
        $r = Get-WmInventory
        $r.errors.Contains('bitlocker') | Should -BeFalse
        $r.errors['bitlocker/E:'] | Should -Be 'GetKeyProtectors: 0x80310000'
        @($r.inventory.bitlocker.Keys) | Should -Be @('C:', 'D:')
        $r.inventory.bitlocker['C:'].type | Should -Be 'system'
        $r.inventory.bitlocker['C:'].method | Should -Be 'xts-aes-256'
        $r.inventory.bitlocker['C:'].protectors['{RP}'] | Should -Be 'recovery password'
        $r.inventory.bitlocker['C:'].protectors['{TPM}'] | Should -Be 'tpm'
        $r.inventory.bitlocker['D:'].protection | Should -Be 'off'
        $r.inventory.bitlocker['D:'].protectors.Count | Should -Be 0
        Should -Invoke Invoke-WmCimMethod -ParameterFilter { $MethodName -eq 'GetKeyProtectorNumericalPassword' } -Times 0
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

Describe 'ConvertFrom-WmUpdateHistory' {
    It 'gives the last installation''s time in UTC as Windows Update has it, not shifted by the computer''s offset' {
        Invoke-InUtcPlusTwo {
            $r = ConvertFrom-WmUpdateHistory -UtcNow ([datetime]::new(2026, 7, 10, 0, 0, 0, [DateTimeKind]::Utc)) -History @(
                New-HistoryEntry ([datetime]'2026-07-01T10:00:00') 2 'KB5000002 cumulative update'
                New-HistoryEntry ([datetime]'2026-07-05T10:00:00') 2 'Security Intelligence Update KB2267602'   # Defender's: left out
                New-HistoryEntry ([datetime]'2026-07-06T10:00:00') 4 'KB5000003 cumulative update'                # failed
                New-HistoryEntry ([datetime]'2026-06-20T10:00:00') 3 'KB5000001')
            $r.LastInstall | Should -Be '2026-07-01T10:00:00Z'
            $r.LastInstallTitle | Should -Be 'KB5000002 cumulative update'
        }
    }

    It 'counts the failures of the 30 days before now in UTC' {
        Invoke-InUtcPlusTwo {
            $now = [datetime]::new(2026, 7, 31, 12, 0, 0, [DateTimeKind]::Utc)
            $r = ConvertFrom-WmUpdateHistory -UtcNow $now -History @(
                New-HistoryEntry ([datetime]'2026-07-01T13:00:00') 4   # 29 days 23 hours before
                New-HistoryEntry ([datetime]'2026-07-01T11:00:00') 5   # 30 days 1 hour before
                New-HistoryEntry ([datetime]'2026-07-20T10:00:00') 4 'KB5000009' 2   # an uninstallation
                New-HistoryEntry ([datetime]'2026-07-21T10:00:00') 2)
            $r.Failed30d | Should -Be 1
            $r.LastInstall | Should -Be '2026-07-21T10:00:00Z'
        }
    }

    It 'gives no installation for an empty history' {
        $r = ConvertFrom-WmUpdateHistory -History @() -UtcNow ([datetime]::UtcNow)
        $r.LastInstall | Should -BeNullOrEmpty
        $r.LastInstallTitle | Should -BeNullOrEmpty
        $r.Failed30d | Should -Be 0
    }
}

Describe 'The library''s system-report: its updates' {
    BeforeAll {
        # Its functions and its updates section, read from the script (the rest of it reads the computer)
        $file = Join-Path $root 'library\jobs\daily\system-report.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
            . ([scriptblock]::Create($f.Extent.Text))
        }
        $call = $ast.Find({ param($n)
            $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-Section' -and
            $n.CommandElements.Count -eq 3 -and $n.CommandElements[1].Extent.Text -eq "'updates'" }, $true)
        $text = $call.CommandElements[2].ScriptBlock.Extent.Text
        $script:updates = [scriptblock]::Create($text.Substring(1, $text.Length - 2))   # without its braces
    }

    It 'counts the failures of the 30 days before now in UTC, as Windows Update''s dates are' {
        $script:history = @(
            New-HistoryEntry ([datetime]::UtcNow.AddDays(-30).AddHours(1)) 4    # just inside the 30 days
            New-HistoryEntry ([datetime]::UtcNow.AddDays(-30).AddHours(-1)) 5   # just outside
            New-HistoryEntry ([datetime]'2026-07-01T10:00:00') 2)
        Mock New-Object -ParameterFilter { $ComObject -eq 'Microsoft.Update.Session' } {
            $searcher = [pscustomobject]@{}
            $searcher | Add-Member ScriptMethod GetTotalHistoryCount { $script:history.Count }
            $searcher | Add-Member ScriptMethod QueryHistory { param($start, $count) $script:history }
            $session = [pscustomobject]@{ Searcher = $searcher }
            $session | Add-Member ScriptMethod CreateUpdateSearcher { $this.Searcher }
            $session
        }
        Mock Test-Path { $false }
        Invoke-InUtcPlusTwo {
            $json = & $script:updates
            $r = $json | ConvertFrom-Json
            $r.kind | Should -Be 'updates'
            $r.failed_30d | Should -Be 1
            $json | Should -Match '"last_install":"2026-07-01T12:00:00"'   # local time, as the report says
        }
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

Describe 'ConvertFrom-WmAvProductState' {
    It 'reads Security Center''s state: on and up to date, off, out of date' {
        $x = ConvertFrom-WmAvProductState 397568   # 0x061100: Defender, on, up to date
        $x.on | Should -BeTrue; $x.up_to_date | Should -BeTrue
        $x = ConvertFrom-WmAvProductState 262144   # 0x040000: off
        $x.on | Should -BeFalse
        $x = ConvertFrom-WmAvProductState 266256   # 0x041010: on, out of date
        $x.on | Should -BeTrue; $x.up_to_date | Should -BeFalse
        $x = ConvertFrom-WmAvProductState $null
        $x.on | Should -BeNullOrEmpty
    }
}
