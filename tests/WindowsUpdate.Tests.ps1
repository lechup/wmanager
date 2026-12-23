# Tests for Windows Update's kinds and what wmanager installs (lib\WindowsUpdate.ps1, v1.1, requirement 15).
BeforeAll {
    . (Join-Path $PSScriptRoot '..\lib\WindowsUpdate.ps1')
    function New-Update {
        param([string[]]$Categories, [bool]$BrowseOnly = $false, [string[]]$KB = @('5034441'), [double]$Size = 52428800,
              [bool]$AsksInput = $false, [string]$Title = 'An update', [string]$DriverClass, [string]$DriverModel,
              [string]$HardwareId)
        $u = [pscustomobject]@{
            Title = $Title; BrowseOnly = $BrowseOnly; KBArticleIDs = $KB; MaxDownloadSize = $Size
            Categories = @($Categories | ForEach-Object { [pscustomobject]@{ CategoryID = $_ } })
            InstallationBehavior = [pscustomobject]@{ CanRequestUserInput = $AsksInput }
        }
        # only a driver's update has a class (IWindowsDriverUpdate)
        if ($DriverClass) {
            $u | Add-Member -NotePropertyName DriverClass -NotePropertyValue $DriverClass
            $u | Add-Member -NotePropertyName DriverModel -NotePropertyValue $DriverModel
            $u | Add-Member -NotePropertyName DriverHardwareID -NotePropertyValue $HardwareId
        }
        $u
    }
    $security = '0FA1201D-4330-4FA8-8AE9-B877473B6441'
    $driver = 'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0'
    $upgrade = '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'
    $product = 'a3c2375d-0c8a-42f9-bce0-28333e198407'   # a product's category (Windows 10), no kind
}

Describe 'Get-WmUpdateKind' {
    It 'takes the kind from the classification, whatever the case of its id, past the product''s category' {
        Get-WmUpdateKind (New-Update @($product, $security)) | Should -Be 'security'
        Get-WmUpdateKind (New-Update @($driver)) | Should -Be 'driver'
        Get-WmUpdateKind (New-Update @($product)) | Should -Be 'other'
        Get-WmUpdateKind (New-Update @($security, $upgrade)) | Should -Be 'upgrade'
    }

    It 'takes a driver of the Firmware class as firmware' {
        Get-WmUpdateKind (New-Update @($driver) -DriverClass 'Firmware') | Should -Be 'firmware'
        Get-WmUpdateKind (New-Update @($driver) -DriverClass 'firmware ') | Should -Be 'firmware'
        Get-WmUpdateKind (New-Update @($driver) -DriverClass 'Display') | Should -Be 'driver'
        Get-WmUpdateKind (New-Update @($security) -DriverClass 'Firmware') | Should -Be 'security'
    }

    It 'takes a driver naming firmware in its title or model as firmware: a dock''s, a disk''s' {
        Get-WmUpdateKind (New-Update @($driver) -DriverClass 'USB' -Title 'Dell - USB - 1.0.31') | Should -Be 'driver'
        Get-WmUpdateKind (New-Update @($driver) -DriverClass 'USB' -Title 'Lenovo - USB - Dock Firmware 1.2') | Should -Be 'firmware'
        Get-WmUpdateKind (New-Update @($driver) -DriverClass 'DiskDrive' -DriverModel 'Samsung NVMe Firmware') | Should -Be 'firmware'
        Get-WmUpdateKind (New-Update @($driver) -DriverClass 'Net' -Title 'Intel - Net - FirmwareTool') | Should -Be 'driver'
        Get-WmUpdateKind (New-Update @($security) -Title 'Security update for firmware') | Should -Be 'security'
    }
}

Describe 'Test-WmUpdateWanted' {
    It 'installs the security, critical, rollup, definition and plain updates; not optional ones, drivers, upgrades' {
        Test-WmUpdateWanted (New-Update @($security)) | Should -BeTrue
        Test-WmUpdateWanted (New-Update @('cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83')) | Should -BeTrue
        Test-WmUpdateWanted (New-Update @('e0789628-ce08-4437-be74-2495b842f43b')) | Should -BeTrue
        Test-WmUpdateWanted (New-Update @($security) -BrowseOnly $true) | Should -BeFalse
        Test-WmUpdateWanted (New-Update @($security) -AsksInput $true) | Should -BeFalse
        Test-WmUpdateWanted (New-Update @($driver)) | Should -BeFalse
        Test-WmUpdateWanted (New-Update @($driver)) -Drivers | Should -BeTrue
        Test-WmUpdateWanted (New-Update @($upgrade)) -Drivers | Should -BeFalse
    }

    It 'never installs firmware, drivers or not' {
        Test-WmUpdateWanted (New-Update @($driver) -DriverClass 'Firmware') | Should -BeFalse
        Test-WmUpdateWanted (New-Update @($driver) -DriverClass 'Firmware') -Drivers | Should -BeFalse
        Test-WmUpdateWanted (New-Update @($driver) -DriverClass 'Display') -Drivers | Should -BeTrue
        $info = ConvertTo-WmUpdateInfo (New-Update @($driver) -DriverClass 'Firmware') -Drivers
        $info.kind | Should -Be 'firmware'
        $info.wanted | Should -BeFalse
    }
}

Describe 'Test-WmDeviceFirmware' {
    BeforeAll {
        $system = '8c4fd61f-1b1f-4a42-a1b8-2e5f1b5e3a10'   # the ESRT's system firmware (type 1)
        $dock = 'f5a1d9c2-2b8e-4a1e-9d3c-7c6f5e4d3b21'     # a device's (type 2)
        $esrt = @{ $system = 1; $dock = 2 }
    }
    It 'takes a device''s firmware: a capsule the ESRT lists as a device''s, or a device''s own firmware driver' {
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Firmware' -HardwareId "UEFI\RES_{$($dock.ToUpper())}&REV_10") -Resources $esrt |
            Should -BeTrue
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'DiskDrive' -DriverModel 'Samsung NVMe Firmware' -HardwareId 'SCSI\DiskSamsung') -Resources $esrt |
            Should -BeTrue
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Firmware' -BrowseOnly $true -HardwareId "UEFI\RES_{$dock}") -Resources $esrt |
            Should -BeTrue   # optional ones too: the signed job asks for them
    }
    It 'never takes the system''s firmware, a capsule not listed, one asking for input, or another kind' {
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Firmware' -HardwareId "UEFI\RES_{$system}") -Resources $esrt | Should -BeFalse
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Firmware' -HardwareId 'UEFI\RES_{00000000-0000-0000-0000-000000000001}') -Resources $esrt |
            Should -BeFalse
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Firmware' -HardwareId "UEFI\RES_{$dock}") -Resources @{} | Should -BeFalse
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Firmware' -AsksInput $true -HardwareId "UEFI\RES_{$dock}") -Resources $esrt |
            Should -BeFalse
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Firmware') -Resources $esrt | Should -BeFalse   # no id
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Firmware' -HardwareId 'UEFI\FW_{x}') -Resources $esrt | Should -BeFalse
        foreach ($t in 'Dell - Firmware - BIOS 1.41.0', 'Lenovo - System Firmware 1.20', 'Intel Management Engine Firmware', 'TPM Firmware',
            'Intel(R) ME Firmware 16.1', 'Intel CSME Firmware', 'Lenovo - Firmware - EC 1.12', 'Infineon Tpm firmware') {
            Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Firmware' -Title $t -HardwareId 'ACPI\VEN_INT') -Resources $esrt |
                Should -BeFalse
        }
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Display') -Resources $esrt | Should -BeFalse
        Test-WmDeviceFirmware (New-Update @($driver) -DriverClass 'Firmware' -Title 'Dock firmware for the dock' -HardwareId 'USB\VID_17EF') -Resources $esrt |
            Should -BeTrue   # "for", "the" no short name
        Test-WmDeviceFirmware (New-Update @($security)) -Resources $esrt | Should -BeFalse
    }
}

Describe 'ConvertTo-WmUpdateInfo' {
    It 'shows an update with its KB, kind, size, and whether wmanager installs it' {
        $i = ConvertTo-WmUpdateInfo (New-Update @($security) -Title '2026-12 Cumulative Update')
        $i.kb | Should -Be 'KB5034441'
        $i.kind | Should -Be 'security'
        $i.size_mb | Should -Be 50
        $i.optional | Should -BeFalse
        $i.wanted | Should -BeTrue
        $d = ConvertTo-WmUpdateInfo (New-Update @('e0789628-ce08-4437-be74-2495b842f43b') -KB @() -Size 0)
        $d.kb | Should -Be ''
        $d.size_mb | Should -BeNullOrEmpty
        (ConvertTo-WmUpdateInfo (New-Update @($security) -Title ('x' * 300))).title.Length | Should -Be 250
        (ConvertTo-WmUpdateInfo (New-Update @($security) -Size (90GB))).size_mb | Should -BeNullOrEmpty
    }
}

Describe 'Test-WmInWindow' {
    It 'tells the window as the agent does: its days, over midnight' {
        $night = [pscustomobject]@{ days = @('Friday', 'Saturday'); start = '22:00'; end = '02:00' }
        Test-WmInWindow $night -At ([datetime]'2026-12-04 21:59') | Should -BeFalse   # a Friday
        Test-WmInWindow $night -At ([datetime]'2026-12-04 22:00') | Should -BeTrue
        Test-WmInWindow $night -At ([datetime]'2026-12-05 01:59') | Should -BeTrue
        Test-WmInWindow $night -At ([datetime]'2026-12-05 02:00') | Should -BeFalse
        Test-WmInWindow $night -At ([datetime]'2026-12-06 01:00') | Should -BeTrue    # Saturday's, past midnight
        Test-WmInWindow $night -At ([datetime]'2026-12-07 01:00') | Should -BeFalse   # Sunday's: none
        Test-WmInWindow $null | Should -BeFalse
    }
}

Describe 'Install-WmWindowsUpdates' {
    BeforeAll {
        function New-FakeCollection {
            $c = [pscustomobject]@{ List = New-Object System.Collections.ArrayList }
            $c | Add-Member ScriptMethod Add { param($u) $this.List.Add($u) }
            $c | Add-Member ScriptProperty Count { $this.List.Count }
            $c | Add-Member ScriptMethod Item { param($i) $this.List[$i] }
            return $c
        }
        function New-FakeSession {
            param([object[]]$Updates, [string[]]$NotDownloaded = @(), [int[]]$Codes = @(), [bool]$Reboot = $false)
            $state = @{ Updates = $Updates; NotDownloaded = $NotDownloaded; Codes = $Codes; Reboot = $Reboot; Online = $null }
            $session = [pscustomobject]@{ State = $state }
            $session | Add-Member ScriptMethod CreateUpdateSearcher {
                $st = $this.State
                $s = [pscustomobject]@{ Online = $false; State = $st }
                $s | Add-Member ScriptMethod Search { param($criteria) $this.State.Online = $this.Online; [pscustomobject]@{ Updates = $this.State.Updates } }
                return $s
            }
            $session | Add-Member ScriptMethod CreateUpdateDownloader {
                $d = [pscustomobject]@{ Updates = $null; State = $this.State }
                $d | Add-Member ScriptMethod Download {
                    foreach ($u in $this.Updates.List) { if ($this.State.NotDownloaded -notcontains $u.Title) { $u.IsDownloaded = $true } }
                }
                return $d
            }
            $session | Add-Member ScriptMethod CreateUpdateInstaller {
                $i = [pscustomobject]@{ Updates = $null; State = $this.State }
                $i | Add-Member ScriptMethod Install {
                    $r = [pscustomobject]@{ RebootRequired = $this.State.Reboot; Codes = $this.State.Codes }
                    $r | Add-Member ScriptMethod GetUpdateResult { param($n) [pscustomobject]@{ ResultCode = $this.Codes[$n] } }
                    return $r
                }
                return $i
            }
            return $session
        }
        function New-Installable {
            param([string]$Title, [string]$Category = $security, [string]$DriverClass, [string]$HardwareId)
            $u = New-Update @($Category) -Title $Title -DriverClass $DriverClass -HardwareId $HardwareId
            $u | Add-Member NoteProperty EulaAccepted $false
            $u | Add-Member NoteProperty IsDownloaded $false
            $u | Add-Member ScriptMethod AcceptEula { $this.EulaAccepted = $true }
            return $u
        }
        Mock New-WmUpdateCollection { New-FakeCollection }
    }
    It 'searches online, accepts the licences, installs what wmanager installs, and tells what happened' {
        $a = New-Installable 'Cumulative'
        $b = New-Installable 'Defender' 'e0789628-ce08-4437-be74-2495b842f43b'
        $c = New-Installable 'Not downloaded'
        $d = New-Installable 'A driver' $driver
        $session = New-FakeSession -Updates @($a, $b, $c, $d) -NotDownloaded @('Not downloaded') -Codes @(2, 4) -Reboot $true
        $r = Install-WmWindowsUpdates -Session $session
        $session.State.Online | Should -BeTrue
        $r.Found | Should -Be 3
        $a.EulaAccepted | Should -BeTrue
        $d.EulaAccepted | Should -BeFalse
        @($r.Installed) | Should -Be @('Cumulative')
        @($r.Failed) | Should -Be @('Not downloaded', 'Defender')
        $r.RebootRequired | Should -BeTrue
    }
    It 'leaves them downloaded for the next window when its window went by while they downloaded' {
        $a = New-Installable 'Cumulative'
        $gone = [pscustomobject]@{ days = @(); start = '18:00'; end = '22:00' }
        $r = Install-WmWindowsUpdates -Session (New-FakeSession -Updates @($a) -Codes @(2)) -Window $gone
        $a.IsDownloaded | Should -BeTrue
        $r.Later | Should -BeTrue
        @($r.Installed).Count | Should -Be 0
        @($r.Failed).Count | Should -Be 0
    }
    It 'installs drivers when asked, and nothing when none is wanted' {
        $d = New-Installable 'A driver' $driver
        $r = Install-WmWindowsUpdates -Session (New-FakeSession -Updates @($d) -Codes @(2)) -Drivers
        @($r.Installed) | Should -Be @('A driver')
        $r = Install-WmWindowsUpdates -Session (New-FakeSession -Updates @((New-Installable 'A driver' $driver)))
        $r.Found | Should -Be 0
        @($r.Installed).Count | Should -Be 0
    }
    It 'installs a device''s firmware only (Install-WmDeviceFirmware), searched for online, the system''s never' {
        $dock = 'f5a1d9c2-2b8e-4a1e-9d3c-7c6f5e4d3b21'
        $system = '8c4fd61f-1b1f-4a42-a1b8-2e5f1b5e3a10'
        $fw = New-Installable 'Dock firmware' $driver 'Firmware' "UEFI\RES_{$dock}"
        $bios = New-Installable 'System firmware' $driver 'Firmware' "UEFI\RES_{$system}"
        $cu = New-Installable 'Cumulative'
        $session = New-FakeSession -Updates @($fw, $bios, $cu) -Codes @(2)
        $r = Install-WmDeviceFirmware -Session $session -Resources @{ $dock = 2; $system = 1 }
        $session.State.Online | Should -BeTrue
        $r.Found | Should -Be 1
        @($r.Installed) | Should -Be @('Dock firmware')
        $bios.IsDownloaded | Should -BeFalse
        $cu.IsDownloaded | Should -BeFalse
        $r = Install-WmDeviceFirmware -Session (New-FakeSession -Updates @($cu)) -Resources @{}
        $r.Found | Should -Be 0
    }
}

Describe 'Invoke-WmWindowsUpdates' {
    BeforeAll {
        function Get-WmSetting { param($Config, $Name, $Default) if ($Config.ContainsKey($Name)) { $Config[$Name] } else { $Default } }
        function Write-WmLog { param($Key, $Arguments, $Level) $script:logged += $Key }
    }
    BeforeEach {
        $script:logged = @()
        $script:WmWindowsNeedsReboot = $false
        Mock Install-WmWindowsUpdates { [pscustomobject]@{ Found = 1; Installed = @('Cumulative'); Failed = @(); RebootRequired = $true } }
    }
    It 'installs in the window only, when the state says so, and flags the restart' {
        $window = [pscustomobject]@{ days = @('Friday'); start = '18:00'; end = '22:00' }
        Invoke-WmWindowsUpdates -Config @{ InstallWindowsUpdates = $false; MaintenanceWindow = $window } -At ([datetime]'2026-12-04 19:00')
        Should -Invoke Install-WmWindowsUpdates -Times 0 -Exactly
        Invoke-WmWindowsUpdates -Config @{ InstallWindowsUpdates = $true; MaintenanceWindow = $window } -At ([datetime]'2026-12-04 23:00')
        Should -Invoke Install-WmWindowsUpdates -Times 0 -Exactly
        $script:logged | Should -Contain 'update.windows_updates_later'
        Invoke-WmWindowsUpdates -Config @{ InstallWindowsUpdates = $true; WindowsUpdateDrivers = $true; MaintenanceWindow = $window } -At ([datetime]'2026-12-04 19:00')
        Should -Invoke Install-WmWindowsUpdates -Times 1 -Exactly -ParameterFilter { $Drivers }
        $script:logged | Should -Contain 'update.windows_updates_installed'
        $script:WmWindowsNeedsReboot | Should -BeTrue
    }
}

Describe 'Test-WmUpdateDriversOn' {
    It 'reads the maintenance the last update kept: drivers only with the updates; none or bad: no' {
        $script:WmAgentSettingsFile = Join-Path $TestDrive 'agent-settings.json'
        Test-WmUpdateDriversOn | Should -BeFalse
        Set-Content $script:WmAgentSettingsFile '{"wm_maintenance":{"install_updates":true,"update_drivers":true}}'
        Test-WmUpdateDriversOn | Should -BeTrue
        Set-Content $script:WmAgentSettingsFile '{"wm_maintenance":{"update_drivers":true}}'
        Test-WmUpdateDriversOn | Should -BeFalse
        Set-Content $script:WmAgentSettingsFile '{not json'
        Test-WmUpdateDriversOn | Should -BeFalse
    }
}
