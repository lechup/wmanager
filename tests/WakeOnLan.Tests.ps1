# Tests for Wake-on-LAN on a computer (lib\WakeOnLan.ps1 and the library's wake-on-lan item; v1.4, parts 17d, 33c-4). The
# makers' WMI is mocked: no Dell, Lenovo or HP is at hand (decided 2026-12-19: their real BIOSes are tried before the
# release). To run (Pester 5):
#   Invoke-Pester .\tests\WakeOnLan.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\WakeOnLan.ps1')
}

Describe 'Get-WmCim and Invoke-WmCim' {
    It 'gives the instances, with the filter; an error other than a missing class or namespace is thrown' {
        Mock Get-CimInstance { [pscustomobject]@{ N = 1 }; [pscustomobject]@{ N = 2 } }
        @(Get-WmCim -Namespace 'root/wmi' -Class 'Lenovo_BiosSetting').Count | Should -Be 2
        @(Get-WmCim -Namespace 'root/HP/InstrumentedBIOS' -Class 'HP_BIOSEnumeration' -Filter "Name='Wake On LAN'").Count | Should -Be 2
        Should -Invoke Get-CimInstance -Times 1 -Exactly -ParameterFilter { $Filter -eq "Name='Wake On LAN'" -and $Namespace -eq 'root/HP/InstrumentedBIOS' }
        Mock Get-CimInstance { throw 'access denied' }
        { Get-WmCim -Namespace 'root/wmi' -Class 'Lenovo_BiosSetting' } | Should -Throw '*access denied*'
    }
    It 'calls a method of the class''s instance by a query, with its arguments or none; one answer only' {
        $script:answers = @([pscustomobject]@{ return = 'Success' })
        Mock Invoke-CimMethod { $script:answers }
        (Invoke-WmCim -Namespace 'root/wmi' -Class 'Lenovo_SetBiosSetting' -Method 'SetBiosSetting' -Arguments @{ parameter = 'x' }).return |
            Should -Be 'Success'
        Should -Invoke Invoke-CimMethod -Times 1 -Exactly -ParameterFilter {
            $Namespace -eq 'root/wmi' -and $Query -eq 'SELECT * FROM Lenovo_SetBiosSetting' -and $MethodName -eq 'SetBiosSetting' -and $Arguments.parameter -eq 'x' }
        $null = Invoke-WmCim -Namespace 'root/wmi' -Class 'Lenovo_SaveBiosSettings' -Method 'SaveBiosSettings'
        Should -Invoke Invoke-CimMethod -Times 1 -Exactly -ParameterFilter { $MethodName -eq 'SaveBiosSettings' -and $null -eq $Arguments }
        $script:answers = @()
        { Invoke-WmCim -Namespace 'root/wmi' -Class 'Lenovo_SaveBiosSettings' -Method 'SaveBiosSettings' } | Should -Throw '*gave 0 answers*'
        $script:answers = @([pscustomobject]@{ return = 'Success' }, [pscustomobject]@{ return = 'Success' })
        { Invoke-WmCim -Namespace 'root/wmi' -Class 'Lenovo_SaveBiosSettings' -Method 'SaveBiosSettings' } | Should -Throw '*gave 2 answers*'
    }
}

Describe 'Get-WmCableAdapters' {
    It 'takes the physical 802.3 adapters, not Wi-Fi' {
        Mock Get-NetAdapter { [pscustomobject]@{ Name = 'Ethernet'; NdisPhysicalMedium = 14 }; [pscustomobject]@{ Name = 'Wi-Fi'; NdisPhysicalMedium = 9 } }
        $a = @(Get-WmCableAdapters)
        $a.Count | Should -Be 1
        $a[0].Name | Should -Be 'Ethernet'
        Should -Invoke Get-NetAdapter -Times 1 -Exactly -ParameterFilter { $Physical }
    }
}

Describe 'Set-WmAdapterWake' {
    BeforeEach {
        $script:adapter = [pscustomobject]@{ Name = 'Ethernet'; InterfaceDescription = 'Realtek PCIe GbE'; MacAddress = '00-16-3E-00-00-42'
                                             PnPDeviceID = 'PCI\VEN_10EC&DEV_8168\4&1' }
        $script:props = @([pscustomobject]@{ RegistryKeyword = '*WakeOnMagicPacket'; RegistryValue = @('0') },
                          [pscustomobject]@{ RegistryKeyword = 'S5WakeOnLan'; RegistryValue = @('1') },
                          [pscustomobject]@{ RegistryKeyword = '*SpeedDuplex'; RegistryValue = @('0') })
        $script:turnOff = 'Enabled'
        # Windows' power WMI: the adapter's instances and another device's whose id starts the same
        $script:wake = @([pscustomobject]@{ InstanceName = 'PCI\VEN_10EC&DEV_8168\4&1_0'; Enable = $false },
                         [pscustomobject]@{ InstanceName = 'PCI\VEN_10EC&DEV_8168\4&10_0'; Enable = $false })
        $script:magicOnly = @([pscustomobject]@{ InstanceName = 'pci\ven_10ec&dev_8168\4&1_0'; EnableWakeOnMagicPacketOnly = $false })
        Mock Get-NetAdapterAdvancedProperty { $script:props }
        Mock Set-NetAdapterAdvancedProperty { }
        Mock Get-NetAdapterPowerManagement { [pscustomobject]@{ WakeOnMagicPacket = 'Enabled'; AllowComputerToTurnOffDevice = $script:turnOff } }
        Mock Get-WmCim -ParameterFilter { $Class -eq 'MSPower_DeviceWakeEnable' } { $script:wake }
        Mock Get-WmCim -ParameterFilter { $Class -eq 'MSNdis_DeviceWakeOnMagicPacketOnly' } { $script:magicOnly }
        Mock Set-WmCimProperty { }
    }
    It 'sets the keywords its driver has that are off, by keyword, without restarting it; lets it wake the computer on a magic packet only' {
        $line = Set-WmAdapterWake -Adapter $script:adapter
        Should -Invoke Set-NetAdapterAdvancedProperty -Times 1 -Exactly
        Should -Invoke Set-NetAdapterAdvancedProperty -Times 1 -Exactly -ParameterFilter {
            $Name -eq 'Ethernet' -and $RegistryKeyword -eq '*WakeOnMagicPacket' -and "$RegistryValue" -eq '1' -and $NoRestart -and $AllProperties }
        Should -Invoke Set-WmCimProperty -Times 2 -Exactly
        Should -Invoke Set-WmCimProperty -Times 1 -Exactly -ParameterFilter { $Name -eq 'Enable' -and $Instance.InstanceName -eq 'PCI\VEN_10EC&DEV_8168\4&1_0' }
        Should -Invoke Set-WmCimProperty -Times 1 -Exactly -ParameterFilter { $Name -eq 'EnableWakeOnMagicPacketOnly' -and $Instance.InstanceName -eq 'pci\ven_10ec&dev_8168\4&1_0' }
        $line | Should -BeExactly 'Ethernet (Realtek PCIe GbE, 00-16-3E-00-00-42): wakes on a magic packet (*WakeOnMagicPacket, S5WakeOnLan), allowed to wake the computer.'
    }
    It 'leaves what is set' {
        $script:props[0].RegistryValue = @('1')
        $script:wake[0].Enable = $true
        $script:magicOnly[0].EnableWakeOnMagicPacketOnly = $true
        Set-WmAdapterWake -Adapter $script:adapter | Should -Match 'allowed to wake the computer\.$'
        Should -Invoke Set-NetAdapterAdvancedProperty -Times 0 -Exactly
        Should -Invoke Set-WmCimProperty -Times 0 -Exactly
    }
    It 'says when its driver has no keyword, Windows can''t let it wake the computer, or keeps it from sleep' {
        $script:props = @()
        $script:wake = @()
        $script:magicOnly = @()
        $script:turnOff = 'Disabled'
        $line = Set-WmAdapterWake -Adapter $script:adapter
        Should -Invoke Set-NetAdapterAdvancedProperty -Times 0 -Exactly
        $line | Should -Match 'its driver has no \*WakeOnMagicPacket'
        $line | Should -Match 'can''t let it wake the computer'
        $line | Should -Match 'doesn''t wake the computer from sleep\.$'
    }
    It 'names an adapter by its exact name, not as a wildcard' {
        $script:adapter.Name = 'Ethernet [dock]'
        $null = Set-WmAdapterWake -Adapter $script:adapter
        Should -Invoke Get-NetAdapterAdvancedProperty -Times 1 -Exactly -ParameterFilter { $Name -eq 'Ethernet `[dock`]' }
        Should -Invoke Set-NetAdapterAdvancedProperty -Times 1 -Exactly -ParameterFilter { $Name -eq 'Ethernet `[dock`]' }
    }
}

Describe 'Set-WmFastStartupOff' {
    BeforeEach {
        $script:policy, $script:hiberboot = $null, 1
        Mock Get-ItemProperty -ParameterFilter { $LiteralPath -like '*Policies*' } { if ($null -ne $script:policy) { [pscustomobject]@{ HiberbootEnabled = $script:policy } } }
        Mock Get-ItemProperty -ParameterFilter { $LiteralPath -like '*Session Manager*' } { if ($null -ne $script:hiberboot) { [pscustomobject]@{ HiberbootEnabled = $script:hiberboot } } }
        Mock New-ItemProperty { }
    }
    It 'turns it off when on or not set' {
        Set-WmFastStartupOff | Should -BeExactly 'on'
        Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq 'HiberbootEnabled' -and $Value -eq 0 -and $PropertyType -eq 'DWord' }
        $script:hiberboot = $null
        Set-WmFastStartupOff | Should -BeExactly 'on'
    }
    It 'leaves it off; says when a policy requires it' {
        $script:hiberboot = 0
        Set-WmFastStartupOff | Should -BeExactly 'off'
        $script:policy = 1
        Set-WmFastStartupOff | Should -BeExactly 'policy'
        Should -Invoke New-ItemProperty -Times 0 -Exactly
    }
}

Describe 'Get-WmBiosMaker' {
    It 'knows Dell, Lenovo and HP by Windows'' manufacturer' {
        Get-WmBiosMaker -Manufacturer 'Dell Inc.' | Should -BeExactly 'dell'
        Get-WmBiosMaker -Manufacturer 'LENOVO' | Should -BeExactly 'lenovo'
        Get-WmBiosMaker -Manufacturer 'HP' | Should -BeExactly 'hp'
        Get-WmBiosMaker -Manufacturer 'Hewlett-Packard ' | Should -BeExactly 'hp'
        Get-WmBiosMaker -Manufacturer 'Micro-Star International Co., Ltd.' | Should -BeExactly ''
        Get-WmBiosMaker -Manufacturer 'QEMU' | Should -BeExactly ''
    }
}

Describe 'Set-WmBiosWake' {
    It 'tells to set another maker''s BIOS by hand' {
        Set-WmBiosWake -Maker '' | Should -BeExactly 'BIOS: not a Dell, Lenovo or HP: turn its wake on LAN on by hand.'
    }

    Context 'Dell' {
        BeforeEach {
            $script:attrs = @{
                WakeOnLan     = @{ Current = 'Disabled'; Possible = @('Disabled', 'LanOnly', 'LanWithPxeBoot', 'WlanOnly', 'LanWlan') }
                DeepSleepCtrl = @{ Current = 'S4AndS5'; Possible = @('Disabled', 'S5Only', 'S4AndS5') }
            }
            $script:adminSet, $script:status, $script:calls = 0, 0, @()
            Mock Get-WmCim -ParameterFilter { $Class -eq 'EnumerationAttribute' } {
                $n = $Filter -replace "^AttributeName='(.*)'$", '$1'
                if ($script:attrs.ContainsKey($n)) {
                    [pscustomobject]@{ AttributeName = $n; CurrentValue = @($script:attrs[$n].Current); PossibleValue = $script:attrs[$n].Possible }
                }
            }
            Mock Get-WmCim -ParameterFilter { $Class -eq 'PasswordObject' } { [pscustomobject]@{ NameId = 'Admin'; IsPasswordSet = $script:adminSet } }
            Mock Invoke-WmCim -ParameterFilter { $Class -eq 'BIOSAttributeInterface' -and $Method -eq 'SetAttribute' } {
                $script:calls += , $Arguments
                [pscustomobject]@{ Status = $script:status }
            }
        }
        It 'turns wake on LAN on (not with PXE) and Deep Sleep off; no password sent to a BIOS without one' {
            $out = @(Set-WmBiosWake -Maker dell -Password 'given')
            $script:calls.Count | Should -Be 2
            $script:calls[0].AttributeName | Should -BeExactly 'WakeOnLan'
            $script:calls[0].AttributeValue | Should -BeExactly 'LanOnly'
            $script:calls[0].SecType | Should -Be 0
            $script:calls[0].SecHndCount | Should -Be 0
            $script:calls[1].AttributeName | Should -BeExactly 'DeepSleepCtrl'
            $script:calls[1].AttributeValue | Should -BeExactly 'Disabled'
            $out | Should -Be @('BIOS: WakeOnLan Disabled -> LanOnly.', 'BIOS: DeepSleepCtrl S4AndS5 -> Disabled.')
        }
        It 'turns PXE''s wake to the disk''s, Wi-Fi''s only to LAN and Wi-Fi''s; LAN and Wi-Fi when LAN only isn''t offered' {
            $script:attrs.WakeOnLan.Current = 'LanWithPxeBoot'
            $null = Set-WmBiosWake -Maker dell
            $script:calls[0].AttributeValue | Should -BeExactly 'LanOnly'
            $script:calls = @()
            $script:attrs.WakeOnLan.Current = 'WlanOnly'
            $null = Set-WmBiosWake -Maker dell
            $script:calls[0].AttributeValue | Should -BeExactly 'LanWlan'
            $script:calls = @()
            $script:attrs.WakeOnLan = @{ Current = 'Disabled'; Possible = @('Disabled', 'LanWlan') }
            $null = Set-WmBiosWake -Maker dell
            $script:calls[0].AttributeValue | Should -BeExactly 'LanWlan'
        }
        It 'gives the administrator''s password when the BIOS has one, and refuses without it; a refusal never shows it' {
            $script:adminSet = 1
            { Set-WmBiosWake -Maker dell } | Should -Throw '*administrator password*BiosPasswordSecret*'
            $script:calls.Count | Should -Be 0
            $null = Set-WmBiosWake -Maker dell -Password 'Sésame-1'
            $bytes = [System.Text.Encoding]::UTF8.GetBytes('Sésame-1')
            $script:calls[0].SecType | Should -Be 1
            $script:calls[0].SecHndCount | Should -Be $bytes.Length
            [Convert]::ToBase64String($script:calls[0].SecHandle) | Should -BeExactly ([Convert]::ToBase64String($bytes))
            $script:status = 3
            $e = { Set-WmBiosWake -Maker dell -Password 'Sésame-1' } | Should -Throw -PassThru
            $e.Exception.Message | Should -BeLike '*refused WakeOnLan=LanOnly: access denied*'
            $e.Exception.Message | Should -Not -BeLike '*Sésame*'
        }
        It 'asks nothing of a BIOS set so already, not even whether it has a password' {
            $script:attrs.WakeOnLan.Current = 'LanWlan'
            $script:attrs.DeepSleepCtrl.Current = 'Disabled'
            $script:adminSet = 1
            Set-WmBiosWake -Maker dell | Should -Be @('BIOS: WakeOnLan is LanWlan.', 'BIOS: DeepSleepCtrl is Disabled.')
            $script:calls.Count | Should -Be 0
            Should -Invoke Get-WmCim -Times 0 -Exactly -ParameterFilter { $Class -eq 'PasswordObject' }
        }
        It 'sets wake on LAN though another setting offers none of its values, which it says; throws when wake on LAN offers none' {
            $script:attrs.DeepSleepCtrl = @{ Current = 'S4AndS5'; Possible = @('S5Only', 'S4AndS5') }
            $out = @(Set-WmBiosWake -Maker dell)
            $out[0] | Should -BeExactly 'BIOS: DeepSleepCtrl offers none of Disabled (it has S5Only, S4AndS5): left S4AndS5.'
            $script:calls.Count | Should -Be 1
            $script:attrs.WakeOnLan = @{ Current = 'Disabled'; Possible = @('Disabled', 'LanWithPxeBoot') }
            { Set-WmBiosWake -Maker dell } | Should -Throw '*WakeOnLan offers none of LanOnly, LanWlan*'
        }
        It 'tells to set by hand an older one without the interface' {
            $script:attrs.Clear()
            Set-WmBiosWake -Maker dell | Should -Match 'no wake on LAN setting.*by hand'
        }
    }

    Context 'Lenovo' {
        BeforeEach {
            $script:settings = @('USBPortAccess,Enable', 'WakeOnLAN,Disable;[Optional:Disable,AC Only,AC and Battery]', 'WakeOnLANDock,Enable')
            $script:selections, $script:state, $script:answer, $script:saved, $script:calls = 'Disable,AC Only,AC and Battery', 0, 'Success', 'Success', @()
            Mock Get-WmCim -ParameterFilter { $Class -eq 'Lenovo_BiosSetting' } { $script:settings | ForEach-Object { [pscustomobject]@{ CurrentSetting = $_ } } }
            Mock Get-WmCim -ParameterFilter { $Class -eq 'Lenovo_BiosPasswordSettings' } { [pscustomobject]@{ PasswordState = $script:state } }
            Mock Invoke-WmCim -ParameterFilter { $Class -eq 'Lenovo_GetBiosSelections' } {
                if ($null -eq $script:selections) { throw 'Invalid method' }
                [pscustomobject]@{ Selections = $script:selections }
            }
            Mock Invoke-WmCim -ParameterFilter { $Class -eq 'Lenovo_SetBiosSetting' } {
                $script:calls += "set $($Arguments.parameter)"
                [pscustomobject]@{ return = $script:answer }
            }
            Mock Invoke-WmCim -ParameterFilter { $Class -eq 'Lenovo_SaveBiosSettings' } {
                if ($null -eq $Arguments) { $script:calls += 'save' } else { $script:calls += "save $($Arguments.parameter)" }
                [pscustomobject]@{ return = $script:saved }
            }
        }
        It 'turns it on (on AC only) and keeps the settings, with the supervisor password when it has one' {
            $script:state = 2
            $out = @(Set-WmBiosWake -Maker lenovo -Password 'Sup3r')
            $script:calls | Should -Be @('set WakeOnLAN,AC Only,Sup3r,ascii,us', 'save Sup3r,ascii,us')
            $out | Should -Be @('BIOS: WakeOnLANDock is Enable.', 'BIOS: WakeOnLAN Disable -> AC Only.',
                                'BIOS: what it starts from after a magic packet is its network boot setting, left as it is.')
        }
        It 'sends no password to a BIOS without one (its save without an argument); a system management password counts as one' {
            $null = Set-WmBiosWake -Maker lenovo -Password 'Sup3r'
            $script:calls | Should -Be @('set WakeOnLAN,AC Only', 'save')
            $script:state = 64
            { Set-WmBiosWake -Maker lenovo } | Should -Throw '*administrator password*'
        }
        It 'takes a desktop''s Primary from the setting''s own list when the BIOS can''t give its choices' {
            $script:settings = @('WakeOnLAN,Disable;[Optional:Disable,Automatic,Primary,Enable]')
            $script:selections = $null
            $null = Set-WmBiosWake -Maker lenovo
            $script:calls[0] | Should -BeExactly 'set WakeOnLAN,Primary'
        }
        It 'sends the value as the BIOS spells it' {
            $script:selections = 'Disable,AC only,AC and Battery'
            $null = Set-WmBiosWake -Maker lenovo
            $script:calls[0] | Should -BeExactly 'set WakeOnLAN,AC only'
        }
        It 'leaves AC and Battery; refuses a password Lenovo''s interface can''t take before trying it' {
            $script:settings = @('WakeOnLAN,AC and Battery')
            Set-WmBiosWake -Maker lenovo | Should -BeExactly 'BIOS: WakeOnLAN is AC and Battery.'
            $script:calls.Count | Should -Be 0
            $script:settings = @('WakeOnLAN,Disable')
            $script:state = 2
            foreach ($bad in 'a,b', 'a;b', 'Pässwort', ' pw', "pw`t") {
                { Set-WmBiosWake -Maker lenovo -Password $bad } | Should -Throw '*ASCII''s printable characters only*'
            }
            $script:calls.Count | Should -Be 0
        }
        It 'throws when the BIOS refuses a setting, or doesn''t keep them' {
            $script:answer = 'Access Denied'
            { Set-WmBiosWake -Maker lenovo } | Should -Throw '*refused WakeOnLAN=AC Only: Access Denied*'
            $script:answer, $script:saved = 'Success', 'Not Supported'
            { Set-WmBiosWake -Maker lenovo } | Should -Throw '*didn''t keep its settings: Not Supported*'
        }
    }

    Context 'HP' {
        BeforeEach {
            $script:enums = @{
                'Wake On LAN'              = @{ Current = 'Disable'; Possible = @('Disable', 'Boot to Network', 'Boot to Hard Drive', 'Follow Boot Order') }
                'S5 Maximum Power Savings' = @{ Current = 'Enable'; Possible = @('Disable', 'Enable') }
            }
            $script:setup, $script:code, $script:calls = 0, 0, @()
            Mock Get-WmCim -ParameterFilter { $Class -eq 'HP_BIOSEnumeration' } {
                $n = $Filter -replace "^Name='(.*)'$", '$1'
                if ($script:enums.ContainsKey($n)) {
                    [pscustomobject]@{ Name = $n; CurrentValue = $script:enums[$n].Current; PossibleValues = $script:enums[$n].Possible }
                }
            }
            Mock Get-WmCim -ParameterFilter { $Class -eq 'HP_BIOSPassword' } { [pscustomobject]@{ Name = 'Setup Password'; IsSet = $script:setup } }
            Mock Invoke-WmCim -ParameterFilter { $Class -eq 'HP_BIOSSettingInterface' -and $Method -eq 'SetBIOSSetting' } {
                $script:calls += , $Arguments
                [pscustomobject]@{ Return = $script:code }
            }
        }
        It 'a notebook: starts from the disk on a magic packet and turns S5''s power savings off; skips what the BIOS hasn''t' {
            $out = @(Set-WmBiosWake -Maker hp)
            $script:calls.Count | Should -Be 2
            $script:calls[0].Name | Should -BeExactly 'Wake On LAN'
            $script:calls[0].Value | Should -BeExactly 'Boot to Hard Drive'
            $script:calls[0].Password | Should -BeExactly ''
            $script:calls[1].Name | Should -BeExactly 'S5 Maximum Power Savings'
            $script:calls[1].Value | Should -BeExactly 'Disable'
            $out | Should -Be @('BIOS: Wake On LAN Disable -> Boot to Hard Drive.', 'BIOS: S5 Maximum Power Savings Enable -> Disable.')
        }
        It 'a desktop: S5 wake on LAN on, its wake starting from the disk' {
            $script:enums = @{
                'S5 Wake On LAN'            = @{ Current = 'Disable'; Possible = @('Disable', 'Enable') }
                'Remote Wakeup Boot Source' = @{ Current = 'Remote Server'; Possible = @('Local Hard Drive', 'Remote Server') }
            }
            $out = @(Set-WmBiosWake -Maker hp)
            $script:calls.Count | Should -Be 2
            $out | Should -Be @('BIOS: S5 Wake On LAN Disable -> Enable.', 'BIOS: Remote Wakeup Boot Source Remote Server -> Local Hard Drive.')
        }
        It 'follows the boot order when the disk isn''t offered, and says so' {
            $script:enums.'Wake On LAN'.Possible = @('Disable', 'Boot to Network', 'Follow Boot Order')
            $out = @(Set-WmBiosWake -Maker hp)
            $script:calls[0].Value | Should -BeExactly 'Follow Boot Order'
            $out[1] | Should -Match 'by its boot order'
        }
        It 'gives the setup password as HP takes it; throws when the BIOS refuses, without the password' {
            $script:setup = 1
            $null = Set-WmBiosWake -Maker hp -Password 'Hp-pass'
            $script:calls[0].Password | Should -BeExactly '<utf-16/>Hp-pass'
            $script:code = 6
            $e = { Set-WmBiosWake -Maker hp -Password 'Hp-pass' } | Should -Throw -PassThru
            $e.Exception.Message | Should -BeLike '*access denied*'
            $e.Exception.Message | Should -Not -BeLike '*Hp-pass*'
        }
        It 'tells to set by hand one without a wake on LAN setting in its interface' {
            $script:enums.Remove('Wake On LAN')
            Set-WmBiosWake -Maker hp | Should -Match 'no wake on LAN setting.*by hand'
            $script:calls.Count | Should -Be 0
        }
    }
}

Describe 'The item wake-on-lan' {
    BeforeAll {
        # The item run as the agent runs a group script, in a process of its own, with a stub of the library (what the
        # item asks of it said on the output) in a ProgramData of the test's own
        $script:data = Join-Path $TestDrive 'data'
        New-Item -ItemType Directory -Force -Path (Join-Path $script:data 'wmanager\lib') | Out-Null
        $stub = @'
function Get-WmCableAdapters { if ($env:STUB_ADAPTERS -ne '0') { [pscustomobject]@{ Name = 'Ethernet' } }; if ($env:STUB_ADAPTERS -eq 'bad') { [pscustomobject]@{ Name = 'Dock' } } }
function Set-WmAdapterWake { param($Adapter) if ($Adapter.Name -eq 'Dock') { throw 'unplugged' }; "adapter $($Adapter.Name)" }
function Set-WmFastStartupOff { 'on' }
function Set-WmBiosWake { param([string]$Password) "bios with a password of $($Password.Length) characters" }
function Get-WmBiosMaker { [string]$env:STUB_MAKER }
function Test-WmBiosPassword { param([string]$Maker) $env:STUB_HAS -eq '1' }
'@
        [IO.File]::WriteAllText((Join-Path $script:data 'wmanager\lib\WakeOnLan.ps1'), $stub, [Text.UTF8Encoding]::new($true))
        $script:itemText = [IO.File]::ReadAllText((Join-Path $root 'library\scripts\wake-on-lan.ps1'))
        function Invoke-WmItem {
            param([hashtable]$Replace = @{}, [hashtable]$Env = @{})
            $text = $script:itemText
            foreach ($k in $Replace.Keys) {
                if (-not $text.Contains($k)) { throw "the item has no $k" }
                $text = $text.Replace($k, $Replace[$k])
            }
            $path = Join-Path $TestDrive 'wake-on-lan.ps1'
            [IO.File]::WriteAllText($path, $text, [Text.UTF8Encoding]::new($true))
            $vars = @{ ProgramData = $script:data; WMANAGER_SCRIPT = 'groups/office/scripts/wake-on-lan.ps1'; STUB_ADAPTERS = '1'
                       WMANAGER_SECRET_BIOSPW = ''; STUB_MAKER = 'dell'; STUB_HAS = '1'; STUB_OWN = ''; STUB_CHANGING = ''
                       STUB_BUSY = ''; STUB_OWN_FAIL = '' }
            foreach ($k in $Env.Keys) { $vars[$k] = $Env[$k] }
            $saved = @{}
            foreach ($k in $vars.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $vars[$k]) }
            try {
                # (Windows PowerShell 5.1 would turn the item's line on stderr into an exception under 'Stop': its exit code decides)
                $ErrorActionPreference = 'Continue'
                $out = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $path 2>&1 | ForEach-Object { [string]$_ })
                [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($out -join "`n") }
            } finally {
                foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
            }
        }
    }
    It 'sets the adapters, Fast Startup and the BIOS' {
        $r = Invoke-WmItem
        $r.Code | Should -Be 0
        $r.Out | Should -BeExactly ("adapter Ethernet`nFast Startup: turned off.`nbios with a password of 0 characters`n" +
                                    'Wake-on-LAN takes effect after the next restart.')
    }
    It 'gives the BIOS the password of the secret named; fails without its value; leaves the BIOS when told' {
        $named = @{ "`$BiosPasswordSecret = ''" = "`$BiosPasswordSecret = 'BiosPw'" }
        $r = Invoke-WmItem -Replace $named -Env @{ WMANAGER_SECRET_BIOSPW = 'Sésame-1' }
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'bios with a password of 8 characters'
        $r = Invoke-WmItem -Replace $named
        $r.Code | Should -Not -Be 0
        $r.Out | Should -Match 'the secret BiosPw isn''t given to this script'
        $r = Invoke-WmItem -Replace @{ '$Bios               = $true' = '$Bios               = $false' }
        $r.Code | Should -Be 0
        $r.Out | Should -Not -Match 'bios'
    }
    It 'takes the computer''s own password before the company''s (revision 2); leaves a BIOS with one while it changes (75)' {
        $own = Join-Path $script:data 'wmanager\lib\BiosPassword.ps1'
        $stub = @'
function Get-WmBiosOwnPassword {
    if ($env:STUB_OWN_FAIL) { throw $env:STUB_OWN_FAIL }
    [pscustomobject]@{ Password = [string]$env:STUB_OWN; Changing = ($env:STUB_CHANGING -eq '1') } }
function Enter-WmBiosLock { if ($env:STUB_BUSY -ne '1') { 'lock' } }
function Exit-WmBiosLock { param($Lock) }
'@
        [IO.File]::WriteAllText($own, $stub, [Text.UTF8Encoding]::new($true))
        try {
            $named = @{ "`$BiosPasswordSecret = ''" = "`$BiosPasswordSecret = 'BiosPw'" }
            $r = Invoke-WmItem -Replace $named -Env @{ WMANAGER_SECRET_BIOSPW = 'Sésame-1'; STUB_OWN = 'pw-ccccccccc' }
            $r.Code | Should -Be 0
            $r.Out | Should -Match 'bios with a password of 12 characters'
            $r = Invoke-WmItem -Replace $named -Env @{ WMANAGER_SECRET_BIOSPW = 'Sésame-1'; STUB_OWN = '' }
            $r.Out | Should -Match 'bios with a password of 8 characters'
            $r = Invoke-WmItem -Env @{ STUB_OWN = 'pw-ccccccccc'; STUB_CHANGING = '1' }
            $r.Code | Should -Be 75
            $r.Out | Should -Match 'adapter Ethernet'
            $r.Out | Should -Match 'its password is being changed'
            $r.Out | Should -Not -Match 'bios with'
            # A BIOS without a password while it changes: set all the same, none needed
            $r = Invoke-WmItem -Env @{ STUB_OWN = 'pw-ccccccccc'; STUB_CHANGING = '1'; STUB_HAS = '' }
            $r.Code | Should -Be 0
            $r.Out | Should -Match 'bios with a password of 0 characters'
            # Another item changing the BIOS now: left until the next run
            $r = Invoke-WmItem -Env @{ STUB_OWN = 'pw-ccccccccc'; STUB_BUSY = '1' }
            $r.Code | Should -Be 75
            $r.Out | Should -Match 'its password is being changed'
            $r = Invoke-WmItem -Env @{ STUB_BUSY = '1'; STUB_HAS = '' }   # (not looked at: maybe being set now)
            $r.Code | Should -Be 75
            $r.Out | Should -Not -Match 'bios with'
            # The agent failing: the adapters set, the run failing after them
            $r = Invoke-WmItem -Env @{ STUB_OWN_FAIL = 'the agent is broken' }
            $r.Code | Should -Not -Be 0
            $r.Out | Should -Match 'adapter Ethernet'
            $r.Out | Should -Match 'Fast Startup: turned off'
            $r.Out | Should -Match 'the BIOS wasn''t set: the agent is broken'
        } finally {
            Remove-Item -LiteralPath $own -Force
        }
    }
    It 'leaves a computer without a cable adapter (75); runs as a group script only; an adapter failing fails the run after the rest' {
        $r = Invoke-WmItem -Env @{ STUB_ADAPTERS = '0' }
        $r.Code | Should -Be 75
        $r.Out | Should -Match 'No cable adapter now'
        $r = Invoke-WmItem -Env @{ WMANAGER_SCRIPT = 'groups/office/jobs/daily/wake-on-lan.ps1' }
        $r.Code | Should -Not -Be 0
        $r.Out | Should -Match 'runs as a group script'
        $r = Invoke-WmItem -Env @{ STUB_ADAPTERS = 'bad' }
        $r.Code | Should -Not -Be 0
        $r.Out | Should -Match 'adapter Ethernet'
        $r.Out | Should -Match 'bios with a password of 0'
        $r.Out | Should -Match 'an adapter wasn''t set: Dock: unplugged'
    }
}
