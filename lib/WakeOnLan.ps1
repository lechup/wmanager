# Wake-on-LAN on a computer (v1.4, requirement 17, part 17d): its cable adapters waking it on a magic packet, and its
# BIOS's own wake on LAN through its maker's WMI interface, which the BIOS brings (Dell, Lenovo, HP; decided 2026-12-17:
# no maker's tool installed). The BIOS's administrator password, when one is set, is the computer's own, which the
# library's job bios-password sets (part 33c, lib\BiosPassword.ps1), or else the company's secret's. The item
# (library/scripts/wake-on-lan.ps1) dot-sources this from %ProgramData%\wmanager\lib, so its functions are kept as they
# are for the items' copies of older revisions. The makers' interfaces are tested against mocks: a real Dell, Lenovo and
# HP are tried before the release. Compatible with Windows PowerShell 5.1.

# The advanced properties set to 1 on a cable adapter whose driver has them, by their registry keyword (never by the
# name shown, which Windows translates): the standard one (the same Set-NetAdapterPowerManagement -WakeOnMagicPacket
# sets), Realtek's for waking from a shutdown (S5) and Intel's PME
$script:WmWakeKeywords = @('*WakeOnMagicPacket', 'S5WakeOnLan', 'EnablePME')

# Windows' power WMI of a device (root/wmi), by class: the property that lets it wake the computer, and the one that
# lets only a magic packet do it
$script:WmDeviceWake = [ordered]@{
    MSPower_DeviceWakeEnable           = 'Enable'
    MSNdis_DeviceWakeOnMagicPacketOnly = 'EnableWakeOnMagicPacketOnly'
}

# What the BIOS should have, by maker: each setting by its name in the maker's interface, the values wanted in order
# (the first the BIOS offers is set; one already set to any of them is left; From: a value replaced by another, as
# Dell's Wi-Fi-only wake by LAN and Wi-Fi). Wake: a setting that turns waking on, of which the BIOS must have one (none:
# set by hand); the others are set when the BIOS has them, a value it doesn't offer said and left. Starting from the
# disk after a magic packet, not the network (PXE): a Dell's and an HP's own settings; a Lenovo's is its network
# boot setting, left as it is.
$script:WmBiosWake = @{
    dell   = @(@{ Name = 'WakeOnLan'; Want = @('LanOnly', 'LanWlan'); From = @{ WlanOnly = 'LanWlan' }; Wake = $true },
               @{ Name = 'DeepSleepCtrl'; Want = @('Disabled') })                    # Deep Sleep: no wake from it
    lenovo = @(@{ Name = 'WakeOnLAN'; Want = @('AC Only', 'Primary', 'Enable', 'AC and Battery'); Wake = $true },
               @{ Name = 'WakeOnLANDock'; Want = @('Enable') })                      # a ThinkPad's dock
    hp     = @(@{ Name = 'Wake On LAN'; Want = @('Boot to Hard Drive', 'Follow Boot Order'); Wake = $true },   # a notebook's
               @{ Name = 'S5 Wake On LAN'; Want = @('Enable'); Wake = $true },        # a desktop's
               @{ Name = 'Remote Wakeup Boot Source'; Want = @('Local Hard Drive') }, # a desktop's: not the network
               @{ Name = 'S5 Maximum Power Savings'; Want = @('Disable') })          # on: no wake from a shutdown
}

# The makers' WMI: Dell's (BIOSes since 2018), Lenovo's and HP's
$script:WmDellAttributes = 'root/dcim/sysman/biosattributes'
$script:WmDellSecurity = 'root/dcim/sysman/wmisecurity'
$script:WmLenovo = 'root/wmi'
$script:WmHp = 'root/HP/InstrumentedBIOS'

# A class's instances, none when Windows has no such namespace or class (a BIOS without that interface).
function Get-WmCim {
    param([Parameter(Mandatory)][string]$Namespace, [Parameter(Mandatory)][string]$Class, [string]$Filter = '')
    $a = @{ Namespace = $Namespace; ClassName = $Class; ErrorAction = 'Stop' }
    if ($Filter) { $a.Filter = $Filter }
    try {
        Get-CimInstance @a
    } catch {
        $e = $_.Exception
        if ($e.GetType().FullName -ne 'Microsoft.Management.Infrastructure.CimException' -or
            @('InvalidNamespace', 'InvalidClass', 'NotFound', 'NotSupported') -notcontains [string]$e.NativeErrorCode) {
            throw
        }
    }
}

# A method of a class's single instance (the makers' interfaces are such), with its arguments (none: $null): what it
# gives back, which must be one answer.
function Invoke-WmCim {
    param([Parameter(Mandatory)][string]$Namespace, [Parameter(Mandatory)][string]$Class, [Parameter(Mandatory)][string]$Method,
          [hashtable]$Arguments = $null)
    $a = @{ Namespace = $Namespace; Query = "SELECT * FROM $Class"; MethodName = $Method; ErrorAction = 'Stop' }
    if ($null -ne $Arguments) { $a.Arguments = $Arguments }
    $r = @(Invoke-CimMethod @a)
    if ($r.Count -ne 1) { throw "the BIOS's $Class.$Method gave $($r.Count) answers, not one" }
    $r[0]
}

# An instance's property set to true (Windows' power WMI of a device).
function Set-WmCimProperty {
    param([Parameter(Mandatory)]$Instance, [Parameter(Mandatory)][string]$Name)
    Set-CimInstance -InputObject $Instance -Property @{ $Name = $true } -ErrorAction Stop
}

# The computer's cable adapters now: physical, 802.3 (NDIS's medium 14; a Wi-Fi one is 9), a dock's or a USB one's too.
function Get-WmCableAdapters {
    Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { [int]$_.NdisPhysicalMedium -eq 14 }
}

# A device allowed to wake the computer, only by a magic packet (its Power Management tab): Windows' power WMI of its
# driver, by the device's id. $false when Windows has none for it (it can't wake the computer).
function Set-WmDeviceWake {
    param([Parameter(Mandatory)][string]$PnpDeviceId)
    $may = $false
    foreach ($class in $script:WmDeviceWake.Keys) {
        $property = $script:WmDeviceWake[$class]
        foreach ($i in @(Get-WmCim -Namespace 'root/wmi' -Class $class)) {
            if (-not ([string]$i.InstanceName).StartsWith($PnpDeviceId + '_', [StringComparison]::OrdinalIgnoreCase)) { continue }
            if (-not $i.$property) { Set-WmCimProperty -Instance $i -Name $property }
            if ($class -eq 'MSPower_DeviceWakeEnable') { $may = $true }
        }
    }
    $may
}

# A cable adapter set to wake the computer on a magic packet: its driver's keywords and its device allowed to wake the
# computer; without restarting it (its connection stays: it takes effect at the next restart). What it did, a line.
function Set-WmAdapterWake {
    param([Parameter(Mandatory)]$Adapter)
    $name = [string]$Adapter.Name
    $exact = [System.Management.Automation.WildcardPattern]::Escape($name)   # (-Name takes wildcards: "Ethernet [dock]")
    # (a driver without advanced properties: none, not an error)
    $props = @(Get-NetAdapterAdvancedProperty -Name $exact -AllProperties -ErrorAction SilentlyContinue)
    $on = @()
    foreach ($k in $script:WmWakeKeywords) {
        $p = @($props | Where-Object { [string]$_.RegistryKeyword -eq $k }) | Select-Object -First 1
        if ($null -eq $p) { continue }
        if ((@($p.RegistryValue) -join '') -ne '1') {
            Set-NetAdapterAdvancedProperty -Name $exact -AllProperties -RegistryKeyword $k -RegistryValue 1 -NoRestart -ErrorAction Stop
        }
        $on += $k
    }
    $may = Set-WmDeviceWake -PnpDeviceId ([string]$Adapter.PnPDeviceID)
    $line = "$name ($($Adapter.InterfaceDescription), $($Adapter.MacAddress)):"
    if ($on -contains '*WakeOnMagicPacket') { $line += " wakes on a magic packet ($($on -join ', '))" }
    else { $line += ' its driver has no *WakeOnMagicPacket: it may not wake on a magic packet' }
    if ($may) { $line += ', allowed to wake the computer' }
    else { $line += '; Windows can''t let it wake the computer (no power management of its device)' }
    # Windows kept from turning it off ("Allow the computer to turn off this device" unticked, as some images do): it
    # wakes from a shutdown, but not from sleep. Said, not changed.
    $pm = Get-NetAdapterPowerManagement -Name $exact -ErrorAction SilentlyContinue
    if ($pm -and [string]$pm.AllowComputerToTurnOffDevice -eq 'Disabled') {
        $line += '; Windows may not turn it off, so it doesn''t wake the computer from sleep'
    }
    $line + '.'
}

# Fast Startup off: "Shut down" a real shutdown, after which the adapters wake the computer (many don't from Fast
# Startup's hibernation). on: it was on, turned off; off: it was off; policy: a group policy requires it (Windows then
# keeps it on, whatever the setting).
function Set-WmFastStartupOff {
    $policy = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name 'HiberbootEnabled' -ErrorAction SilentlyContinue).HiberbootEnabled
    if ($policy -eq 1) { return 'policy' }
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
    $now = (Get-ItemProperty -LiteralPath $key -Name 'HiberbootEnabled' -ErrorAction SilentlyContinue).HiberbootEnabled
    if ($now -eq 0) { return 'off' }
    New-ItemProperty -LiteralPath $key -Name 'HiberbootEnabled' -Value 0 -PropertyType DWord -Force | Out-Null
    'on'
}

# The computer's maker as its BIOS's interface goes: dell, lenovo, hp, or '' (another's: set by hand).
function Get-WmBiosMaker {
    param([string]$Manufacturer = [string](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Manufacturer)
    switch -Regex ($Manufacturer.Trim()) {
        '^Dell' { return 'dell' }
        '^Lenovo' { return 'lenovo' }
        '^(HP|Hewlett)' { return 'hp' }
    }
    ''
}

# A BIOS setting by its name in its maker's interface: its name as the BIOS spells it, its current value and the values
# it offers; $null when the BIOS hasn't it.
function Get-WmBiosSetting {
    param([Parameter(Mandatory)][string]$Maker, [Parameter(Mandatory)][string]$Name)
    switch ($Maker) {
        'dell' {
            $a = @(Get-WmCim -Namespace $script:WmDellAttributes -Class 'EnumerationAttribute' -Filter "AttributeName='$Name'") |
                Select-Object -First 1
            if ($null -eq $a) { return $null }
            return @{ Name = [string]$a.AttributeName; Current = [string](@($a.CurrentValue) | Select-Object -First 1)
                      Possible = @($a.PossibleValue | ForEach-Object { [string]$_ }) }
        }
        'lenovo' {
            # "WakeOnLAN,AC Only", newer ones with ";[Optional:Disable,AC Only,AC and Battery]" after
            foreach ($s in @(Get-WmCim -Namespace $script:WmLenovo -Class 'Lenovo_BiosSetting')) {
                $text = [string]$s.CurrentSetting
                if (-not $text.StartsWith($Name + ',', [StringComparison]::OrdinalIgnoreCase)) { continue }
                $value, $rest = $text.Substring($Name.Length + 1) -split ';', 2
                $possible = ''
                try {
                    $r = Invoke-WmCim -Namespace $script:WmLenovo -Class 'Lenovo_GetBiosSelections' -Method 'GetBiosSelections' -Arguments @{ Item = $Name }
                    $possible = [string]$r.Selections
                } catch {
                    $possible = ''   # (an older BIOS without it: its setting's own list, when it has one)
                }
                if (-not $possible -and [string]$rest -match '\[Optional:([^\]]*)\]') { $possible = $Matches[1] }
                return @{ Name = $text.Substring(0, $Name.Length); Current = $value
                          Possible = @($possible.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            }
            return $null
        }
        'hp' {
            $e = @(Get-WmCim -Namespace $script:WmHp -Class 'HP_BIOSEnumeration' -Filter "Name='$Name'") | Select-Object -First 1
            if ($null -eq $e) { return $null }
            return @{ Name = [string]$e.Name; Current = [string]$e.CurrentValue; Possible = @($e.PossibleValues | ForEach-Object { [string]$_ }) }
        }
    }
    throw "no BIOS interface of the maker $Maker"
}

# Whether the BIOS has an administrator's password, which its settings' changes then need (Dell's Admin, Lenovo's
# supervisor or system management password, HP's setup password).
function Test-WmBiosPassword {
    param([Parameter(Mandatory)][string]$Maker)
    switch ($Maker) {
        'dell' { return [bool](@(Get-WmCim -Namespace $script:WmDellSecurity -Class 'PasswordObject' -Filter "NameId='Admin'") |
                               Where-Object { [int]$_.IsPasswordSet -eq 1 }) }
        'lenovo' { return [bool](@(Get-WmCim -Namespace $script:WmLenovo -Class 'Lenovo_BiosPasswordSettings') |
                                 Where-Object { ([int]$_.PasswordState -band 66) -ne 0 }) }   # 2 supervisor, 64 system management
        'hp' { return [bool](@(Get-WmCim -Namespace $script:WmHp -Class 'HP_BIOSPassword' -Filter "Name='Setup Password'") |
                             Where-Object { [int]$_.IsSet -eq 1 }) }
    }
    throw "no BIOS interface of the maker $Maker"
}

# A BIOS setting set through its maker's interface (Lenovo's kept by Save-WmLenovoBios after), with the
# administrator's password ('' none); throws when the BIOS refuses (never with the password in the message).
function Set-WmBiosSetting {
    param([Parameter(Mandatory)][string]$Maker, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Value,
          [string]$Password = '')
    switch ($Maker) {
        'dell' {
            $bytes = [byte[]]@()
            if ($Password) { $bytes = [System.Text.Encoding]::UTF8.GetBytes($Password) }
            $r = Invoke-WmCim -Namespace $script:WmDellAttributes -Class 'BIOSAttributeInterface' -Method 'SetAttribute' -Arguments @{
                SecType = [uint32]([int][bool]$Password); SecHndCount = [uint32]$bytes.Length; SecHandle = $bytes
                AttributeName = $Name; AttributeValue = $Value }
            $codes = @{ 1 = 'failed'; 2 = 'invalid parameter'; 3 = 'access denied (the password?)'; 4 = 'not supported'; 5 = 'memory error'; 6 = 'protocol error' }
            if ($null -eq $r.Status -or [int]$r.Status -ne 0) { throw "the BIOS refused $Name=${Value}: $($codes[[int]$r.Status]) ($($r.Status))" }
        }
        'lenovo' {
            $parameter = "$Name,$Value"
            $auth = Get-WmLenovoAuth $Password
            if ($auth) { $parameter += ",$auth" }
            $r = Invoke-WmCim -Namespace $script:WmLenovo -Class 'Lenovo_SetBiosSetting' -Method 'SetBiosSetting' -Arguments @{ parameter = $parameter }
            if ([string]$r.return -ne 'Success') { throw "the BIOS refused $Name=${Value}: $($r.return)" }
        }
        'hp' {
            $auth = ''
            if ($Password) { $auth = '<utf-16/>' + $Password }
            $r = Invoke-WmCim -Namespace $script:WmHp -Class 'HP_BIOSSettingInterface' -Method 'SetBIOSSetting' -Arguments @{
                Name = $Name; Value = $Value; Password = $auth }
            $codes = @{ 1 = 'not supported'; 2 = 'unknown error'; 3 = 'timeout'; 4 = 'failed'; 5 = 'invalid parameter'; 6 = 'access denied (the password?)' }
            if ($null -eq $r.Return -or [int]$r.Return -ne 0) { throw "the BIOS refused $Name=${Value}: $($codes[[int]$r.Return]) ($($r.Return))" }
        }
        default { throw "no BIOS interface of the maker $Maker" }
    }
}

# Lenovo's password words after a setting: '' for none, or the password, its encoding and keyboard. A password that
# way can't carry (a comma or a semicolon, or anything but ASCII's printable characters) is refused before any try.
function Get-WmLenovoAuth {
    param([string]$Password = '')
    if (-not $Password) { return '' }
    if ($Password -match '[,;]' -or $Password -cmatch '[^\x20-\x7E]' -or $Password.Trim() -ne $Password) {
        throw 'Lenovo''s BIOS interface takes a password of ASCII''s printable characters only, without a comma, a semicolon or spaces at its ends'
    }
    "$Password,ascii,us"
}

# Lenovo's settings set kept (they are lost without it): no argument without a password.
function Save-WmLenovoBios {
    param([string]$Password = '')
    $auth = Get-WmLenovoAuth $Password
    $arguments = $null
    if ($auth) { $arguments = @{ parameter = $auth } }
    $r = Invoke-WmCim -Namespace $script:WmLenovo -Class 'Lenovo_SaveBiosSettings' -Method 'SaveBiosSettings' -Arguments $arguments
    if ([string]$r.return -ne 'Success') { throw "the BIOS didn't keep its settings: $($r.return)" }
}

# The BIOS's wake on LAN on through its maker's interface (WmBiosWake), with the administrator's password when it has
# one; nothing asked of it when it is so already. Lines of what it found and did; throws when it can't (a password
# set but not given, a refusal, a wake setting without the values wanted). Another maker's BIOS, or one without any of
# its maker's wake settings in its interface: a line to set it by hand.
function Set-WmBiosWake {
    param([string]$Password = '', [string]$Maker = (Get-WmBiosMaker))
    if (-not $Maker -or -not $script:WmBiosWake.ContainsKey($Maker)) {
        return 'BIOS: not a Dell, Lenovo or HP: turn its wake on LAN on by hand.'
    }
    $out, $changes, $wakes = @(), @(), 0
    foreach ($w in $script:WmBiosWake[$Maker]) {
        $s = Get-WmBiosSetting -Maker $Maker -Name $w.Name
        if ($null -eq $s) { continue }
        if ($w.Wake) { $wakes++ }
        $offered = { param($v) @($s.Possible | Where-Object { $_ -eq $v }) | Select-Object -First 1 }   # (the BIOS's spelling)
        if ($w.Want -contains $s.Current) { $out += "BIOS: $($s.Name) is $($s.Current)."; continue }
        $value = $null
        if ($w.From -and $w.From.ContainsKey($s.Current)) { $value = & $offered $w.From[$s.Current] }
        if (-not $value) { $value = @($w.Want | ForEach-Object { & $offered $_ } | Where-Object { $_ }) | Select-Object -First 1 }
        if (-not $value) {
            $what = "BIOS: $($s.Name) offers none of $($w.Want -join ', ') (it has $($s.Possible -join ', '))"
            if ($w.Wake) { throw $what }
            $out += "${what}: left $($s.Current)."
            continue
        }
        $changes += @{ Name = $s.Name; Value = $value; Was = $s.Current }
    }
    if ($wakes -eq 0) { return "BIOS: its maker's interface has no wake on LAN setting (an older model?): turn it on by hand." }
    if ($changes.Count -eq 0) { return $out }
    if (-not (Test-WmBiosPassword -Maker $Maker)) {
        $Password = ''   # (none needed: not sent)
    } elseif (-not $Password) {
        throw 'the BIOS has an administrator password wmanager doesn''t hold: add the job bios-password, or name its secret in BiosPasswordSecret and in a wmanager-secrets line'
    }
    foreach ($c in $changes) {
        Set-WmBiosSetting -Maker $Maker -Name $c.Name -Value $c.Value -Password $Password
        $out += "BIOS: $($c.Name) $($c.Was) -> $($c.Value)."
        if ($c.Value -eq 'Follow Boot Order') { $out += 'BIOS: a magic packet starts it by its boot order: the disk first there, or it starts from the network.' }
    }
    if ($Maker -eq 'lenovo') {
        Save-WmLenovoBios -Password $Password
        $out += 'BIOS: what it starts from after a magic packet is its network boot setting, left as it is.'
    }
    $out
}
