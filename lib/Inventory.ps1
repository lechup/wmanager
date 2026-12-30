# The inventory (requirement 12, docs/agent.md "The inventory"): on a computer with wmanager-agent, once a day, the
# hardware and its health, Windows and its activation, updates, Defender, BitLocker, the TPM, Secure Boot, the
# computer's certificates, the local administrators, the last signed-in user and the programs with their versions
# (the computer's, and each signed-in user's), written to state\inventory.json for the agent to give the server. It is
# the daily system report of the library (library/jobs/daily/system-report.ps1, which stays as it is for Loki), and
# always there, whatever the company's state.
#
# The report: { version: 1, at, inventory: {...}, now: {...}, errors: { section: message } }. "inventory" is what
# the server keeps the changes of (each value, when it changed); "now" what changes all the time (free space, uptime,
# the age of Defender's signatures), kept only as last seen. Objects are keyed by what names them (a drive, a
# program's name), so each value has a path. A section that can't be read is in "errors", and the server keeps what
# it had of it.
# Compatible with Windows PowerShell 5.1.

# The waiting Windows updates' kinds (v1.1, requirement 15)
. (Join-Path $PSScriptRoot 'WindowsUpdate.ps1')
# The Chocolatey packages installed (v1.1, requirement 32)
. (Join-Path $PSScriptRoot 'Choco.ps1')

$script:WmInventoryFile = Join-Path $script:WmStateDir 'inventory.json'

function Get-WmGb { param($Bytes) if ($null -eq $Bytes) { return $null }; [math]::Round([double]$Bytes / 1GB, 1) }

# One drive's BitLocker as the inventory has it (v1.2, requirement 27), from what WMI's Win32_EncryptableVolume read:
# its kind (the system drive, a fixed one), protection, conversion, encryption method, and its protectors by id with
# their kind (never a key). Protectors: objects with Id and Kind (GetKeyProtectorType). A value not read ($null)
# stays none, not the first of its names.
function ConvertTo-WmBitLockerDrive {
    param($VolumeType, $Protection, $Conversion, $Method, [object[]]$Protectors = @())
    $types       = @{ 0 = 'system'; 1 = 'fixed'; 2 = 'removable' }
    $protections = @{ 0 = 'off'; 1 = 'on'; 2 = 'unknown' }
    $conversions = @{ 0 = 'decrypted'; 1 = 'encrypted'; 2 = 'encrypting'; 3 = 'decrypting'; 4 = 'encryption paused'; 5 = 'decryption paused' }
    $methods     = @{ 0 = 'none'; 1 = 'aes-128-diffuser'; 2 = 'aes-256-diffuser'; 3 = 'aes-128'; 4 = 'aes-256'; 5 = 'hardware'; 6 = 'xts-aes-128'; 7 = 'xts-aes-256' }
    $kinds       = @{ 0 = 'unknown'; 1 = 'tpm'; 2 = 'external key'; 3 = 'recovery password'; 4 = 'tpm+pin'; 5 = 'tpm+startup key'
                      6 = 'tpm+pin+startup key'; 7 = 'public key'; 8 = 'password'; 9 = 'tpm certificate'; 10 = 'sid' }
    $name = {
        param($map, $n)
        $i = 0
        if ($null -eq $n) { $null } elseif ([int]::TryParse("$n", [ref]$i) -and $map.ContainsKey($i)) { $map[$i] } else { "unknown ($n)" }
    }
    $byId = [ordered]@{}
    foreach ($p in @($Protectors | Where-Object { $_ -and $_.Id } | Sort-Object Id)) { $byId[[string]$p.Id] = & $name $kinds $p.Kind }
    [ordered]@{
        type       = & $name $types $VolumeType
        protection = & $name $protections $Protection
        status     = & $name $conversions $Conversion
        method     = & $name $methods $Method
        protectors = $byId
    }
}

# A WMI method of an object, as Invoke-CimMethod calls it (a function of its own, for the tests to stand in for)
function Invoke-WmCimMethod {
    param($InputObject, [string]$MethodName, [hashtable]$Arguments = @{})
    Invoke-CimMethod -InputObject $InputObject -MethodName $MethodName -Arguments $Arguments
}

# An antivirus Windows' Security Center reports on (v1.2, requirement 14's check): its productState's bits, as
# Security Center keeps them (not documented by Microsoft; the decoding every tool uses): 0x1000 its real-time
# scanning on, 0x10 its signatures out of date.
function ConvertFrom-WmAvProductState {
    param($State)
    $s = 0L
    if (-not [long]::TryParse([string]$State, [ref]$s)) { return [ordered]@{ on = $null; up_to_date = $null } }
    [ordered]@{ on = (($s -band 0x1000) -ne 0); up_to_date = (($s -band 0x10) -eq 0) }
}

# One value: $null when it can't be read, so the rest of its section still gets reported
function Get-WmInventoryValue {
    param([scriptblock]$Body)
    $ErrorActionPreference = 'Stop'   # an error it only writes (a WMI hiccup) is none too: no value, not a false one
    try { & $Body } catch { $null }
}

# The programs installed for the whole computer (its uninstall keys, 64 and 32 bit). Entries: objects with
# DisplayName, DisplayVersion, Publisher, SystemComponent, ParentKeyName, ReleaseType.
function Get-WmProgramEntries {
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue
        }
    }
}

# The programs installed for each user (their own uninstall keys), of the profiles signed in now: Profiles, by the
# profile's folder, its entries; NotRead, the folders of the others. No hive is loaded for this (a user signing in
# while theirs is would get a temporary profile): the server keeps what it had of a profile not read.
function Get-WmUserProgramEntries {
    $profiles = @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop |
                  Where-Object { -not $_.Special -and $_.LocalPath -and ($_.SID -like 'S-1-5-21-*' -or $_.SID -like 'S-1-12-1-*') } |
                  Sort-Object LocalPath)
    $read = [ordered]@{}
    $notRead = @()
    foreach ($p in $profiles) {
        $root = "Registry::HKEY_USERS\$($p.SID)"
        if (-not (Test-Path -LiteralPath $root)) { $notRead += [string]$p.LocalPath; continue }
        $read[[string]$p.LocalPath] = @(foreach ($key in @(Get-ChildItem -LiteralPath "$root\Software\Microsoft\Windows\CurrentVersion\Uninstall" -ErrorAction SilentlyContinue)) {
            Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue
        })
    }
    [pscustomobject]@{ Profiles = $read; NotRead = $notRead }
}

# The Chocolatey packages installed: { id: version }, by id (lower case). Chocolatey older than 2 (or none) is an
# error: its "list" would give its feed's packages.
function Get-WmPackageInventory {
    $v = Get-WmChocoVersion
    if (-not $v -or $v -lt [version]'2.0') { throw "no Chocolatey 2 to list the packages (found: $v)" }
    $map = Get-WmInstalledPackages -Strict   # a failed list is the section's error, not "none installed"
    $out = [ordered]@{}
    foreach ($k in @($map.Keys | Sort-Object)) { $out[$k] = [string]$map[$k] }
    return $out
}

# The programs by name: { name: { version, publisher } }, without the system's components and updates. A name
# installed twice (32 and 64 bit) keeps its lowest version, so a search for one older than a version finds it, and
# says how many there are.
function ConvertTo-WmProgramList {
    param([object[]]$Entries = @())
    $byName = @{}
    foreach ($e in $Entries) {
        $name = [string]$e.DisplayName
        if (-not $name.Trim()) { continue }
        if ([string]$e.SystemComponent -eq '1' -or $e.ParentKeyName -or [string]$e.ReleaseType -match 'Update|Hotfix') { continue }
        $name = $name.Trim()
        # The server keeps names of 300 bytes (UTF-8): cut to 250
        while ([Text.Encoding]::UTF8.GetByteCount($name) -gt 250) { $name = $name.Substring(0, $name.Length - 1) }
        $version = ([string]$e.DisplayVersion).Trim()
        $one = [ordered]@{ version = $(if ($version) { $version } else { $null }); publisher = $(if ($e.Publisher) { ([string]$e.Publisher).Trim() } else { $null }) }
        if (-not $byName.ContainsKey($name)) { $byName[$name] = $one; continue }
        $had = $byName[$name]
        $count = 2; if ($had.Contains('count')) { $count = $had.count + 1 }
        if ($version -and (-not $had.version -or (Compare-WmVersion $version $had.version) -lt 0)) { $had.version = $version }
        $had.count = $count
    }
    $out = [ordered]@{}
    foreach ($name in @($byName.Keys | Sort-Object)) { $out[$name] = $byName[$name] }
    $out
}

# Compares two versions as the panel does: by their numbers, part by part (1.10 is above 1.9), text after them as
# text. -1, 0 or 1.
function Compare-WmVersion {
    param([string]$A, [string]$B)
    $pa = @([regex]::Matches($A, '\d+|[^\d.]+') | ForEach-Object { $_.Value })
    $pb = @([regex]::Matches($B, '\d+|[^\d.]+') | ForEach-Object { $_.Value })
    for ($i = 0; $i -lt [Math]::Max($pa.Count, $pb.Count); $i++) {
        if ($i -ge $pa.Count) { return -1 }
        if ($i -ge $pb.Count) { return 1 }
        $x = $pa[$i]; $y = $pb[$i]
        if ($x -match '^\d+$' -and $y -match '^\d+$') {
            # Numbers of any length: without their leading zeros, the longer is larger, then digit by digit
            $x = $x.TrimStart('0'); $y = $y.TrimStart('0')
            $c = $x.Length.CompareTo($y.Length)
            if ($c -eq 0) { $c = [string]::CompareOrdinal($x, $y) }
        } else {
            $c = [string]::CompareOrdinal($x, $y)
        }
        if ($c -ne 0) { return [Math]::Sign($c) }
    }
    0
}

# The last user who signed in, as the sign-in screen shows it (e.g. AzureAD\JanKowalski, .\jan)
function Get-WmLastUser {
    $ui = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI' -ErrorAction Stop
    foreach ($name in @('LastLoggedOnUser', 'LastLoggedOnSAMUser')) {
        $v = [string]$ui.$name
        if ($v) { return $v }
    }
    $null
}

# The members of the local Administrators group (S-1-5-32-544), sorted. Get-LocalGroupMember fails on some computers
# with Entra ID members, so the old ADSI interface is used instead.
function Get-WmLocalAdmins {
    $group = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    @(([ADSI]"WinNT://./$group,group").psbase.Invoke('Members') | ForEach-Object {
        $path = $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)
        $path -replace '^WinNT://', '' -replace '/', '\'
    } | Sort-Object)
}

# The local accounts (v1.3, requirement 31), by name: enabled, where it signs in from (PrincipalSource: Local,
# MicrosoftAccount...), an administrator (a member of Administrators itself), one Windows makes, the employee's id of
# a wmanager employee's account (its description's mark), whether its password must be changed at the next sign-in,
# and whether one is required (an employee's without one of their own yet, as employee-join leaves it until the hourly
# run sees their own: the panel's list, an alert after 24 hours). Read from the accounts' flags (ADSI), never by
# trying a sign-in, which would log a failed one. One that can't be read is in -Errors (the server keeps what it had
# of it); the first WmMaxLocalAccounts by name, so a computer's accounts can't make the report one the server refuses.
$script:WmMaxLocalAccounts = 200
function Get-WmLocalAccounts {
    param([hashtable]$Errors = @{})
    $admins = @(Get-WmAdminSidList)
    $out = [ordered]@{}
    foreach ($u in @(Get-LocalUser | Sort-Object Name | Select-Object -First $script:WmMaxLocalAccounts)) {
        try { $flags = Read-WmAccountFlags -Name $u.Name }
        catch { $Errors["local_accounts/$($u.Name)"] = [string]$_.Exception.Message; continue }
        $a = [ordered]@{
            enabled           = [bool]$u.Enabled
            source            = [string]$u.PrincipalSource
            admin             = $admins -contains $u.SID.Value
            builtin           = @(500, 501, 503, 504) -contains [long](([string]$u.SID.Value) -split '-')[-1]
            password_change   = [bool]($flags -band 0x800000)   # UF_PASSWORD_EXPIRED
            password_required = -not ($flags -band 0x20)        # UF_PASSWD_NOTREQD
        }
        if ([string]$u.Description -cmatch '^wmanager:e:([0-9a-f]{32})\z') { $a.employee = $Matches[1] }
        $out[$u.Name] = $a
    }
    $out
}

# The SIDs of the members of the local Administrators group themselves (ADSI, as Get-WmLocalAdmins)
function Get-WmAdminSidList {
    $name = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    @(([ADSI]"WinNT://./$name,group").psbase.Invoke('Members') | ForEach-Object {
        $bytes = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
        (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value
    })
}

# A local account's flags (ADSI's UserFlags)
function Read-WmAccountFlags { param([Parameter(Mandatory = $true)][string]$Name) [int](([ADSI]"WinNT://./$Name,user").UserFlags.Value) }

# The computer's kind by its SMBIOS chassis types (the first one known): laptop (portable, laptop, notebook, sub
# notebook, convertible, detachable), tablet (hand held, tablet), desktop (desktop, low profile, pizza box, the
# towers, all in one, space-saving, lunch box, mini PC, stick PC), server (main server, rack mount, blade) or other
function Get-WmChassis {
    param([object[]]$Types)
    foreach ($t in @($Types)) {
        switch ([int]$t) {
            { $_ -in 8, 9, 10, 14, 31, 32 } { return 'laptop' }
            { $_ -in 11, 30 } { return 'tablet' }
            { $_ -in 3, 4, 5, 6, 7, 13, 15, 16, 35, 36 } { return 'desktop' }
            { $_ -in 17, 23, 28 } { return 'server' }
        }
    }
    'other'
}

# What Windows Update's history says (its entries, newest or not): the last installation that succeeded (in UTC, and
# its title) and the installations that failed in the 30 days before $UtcNow. Installations only (Operation 1), without
# the daily Defender definition and platform updates. An entry's Date is UTC but says nothing of it (its kind is
# Unspecified): ToUniversalTime would shift it by the computer's offset once more, and Get-Date is the local time.
function ConvertFrom-WmUpdateHistory {
    param([AllowEmptyCollection()][object[]]$History, [Parameter(Mandatory = $true)][datetime]$UtcNow)
    $utc = { param($d) [datetime]::SpecifyKind([datetime]$d, [DateTimeKind]::Utc) }
    $installs = @($History | Where-Object { $_.Operation -eq 1 -and $_.Title -notmatch 'KB2267602|KB4052623|KB915597' } |
                  Sort-Object Date -Descending)
    $ok = $installs | Where-Object { $_.ResultCode -eq 2 -or $_.ResultCode -eq 3 } | Select-Object -First 1
    $limit = [datetime]::SpecifyKind($UtcNow.AddDays(-30), [DateTimeKind]::Utc)
    return [pscustomobject]@{
        LastInstall      = $(if ($ok) { (& $utc $ok.Date).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $null })
        LastInstallTitle = $(if ($ok) { [string]$ok.Title } else { $null })
        Failed30d        = @($installs | Where-Object { ($_.ResultCode -eq 4 -or $_.ResultCode -eq 5) -and (& $utc $_.Date) -gt $limit }).Count
    }
}

# The report, read from this computer
function Get-WmInventory {
    # An error a command only writes (a WMI hiccup) stops its section, as one it throws: the section is in errors and
    # the server keeps what it had of it, rather than values made empty, or "off", by the error
    $ErrorActionPreference = 'Stop'
    $inv = [ordered]@{}
    $now = [ordered]@{}
    $errors = [ordered]@{}
    $section = {
        param([string]$Name, [scriptblock]$Body)
        try { & $Body } catch { $errors[$Name] = [string]$_.Exception.Message }
    }

    & $section 'system' {
        $os   = Get-CimInstance Win32_OperatingSystem
        $cs   = Get-CimInstance Win32_ComputerSystem
        $bios = Get-CimInstance Win32_BIOS
        $cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1
        $cv   = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $inv.system = [ordered]@{
            manufacturer = [string]$cs.Manufacturer
            model        = [string]$cs.Model
            serial       = [string]$bios.SerialNumber
            os           = [string]$os.Caption
            edition      = [string]$cv.EditionID   # Core, Professional, Enterprise...: not translated, unlike os
            version      = [string]$cv.DisplayVersion
            build        = "$($os.BuildNumber).$($cv.UBR)"
            cpu          = "$($cpu.Name)".Trim()
            ram_gb       = Get-WmGb $cs.TotalPhysicalMemory
            domain       = $(if ($cs.PartOfDomain) { [string]$cs.Domain } else { $null })
        }
        $now.ram_free_gb = Get-WmGb ($os.FreePhysicalMemory * 1KB)   # FreePhysicalMemory is in KB
        $now.last_boot   = $os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $now.uptime_days = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
    }

    # The BIOS (v1.4, requirement 33): its maker, version and date, and the computer's kind by its chassis; in the
    # history, so a BIOS updated shows as a change
    & $section 'bios' {
        $bios = Get-CimInstance Win32_BIOS
        $enclosure = Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1
        $inv.bios = [ordered]@{
            maker   = "$($bios.Manufacturer)".Trim()
            version = "$($bios.SMBIOSBIOSVersion)".Trim()
            # CIM's date is UTC, given as local time
            date    = $(if ($bios.ReleaseDate -is [datetime]) { $bios.ReleaseDate.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { $null })
            chassis = Get-WmChassis $enclosure.ChassisTypes
        }
    }

    & $section 'disks' {
        $disks = [ordered]@{}; $free = [ordered]@{}
        foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Sort-Object DeviceID)) {
            $disks[[string]$d.DeviceID] = [ordered]@{ size_gb = Get-WmGb $d.Size }
            $pct = $null
            if ($d.Size) { $pct = [math]::Round(100 * $d.FreeSpace / $d.Size) }
            $free[[string]$d.DeviceID] = [ordered]@{ free_gb = Get-WmGb $d.FreeSpace; free_pct = $pct }
        }
        $inv.disks = $disks
        $now.disks = $free
    }

    & $section 'updates' {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        $history = @()
        if ($count -gt 0) { $history = @($searcher.QueryHistory(0, [Math]::Min($count, 300))) }
        $read = ConvertFrom-WmUpdateHistory -History $history -UtcNow ([datetime]::UtcNow)
        $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                   (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
        $inv.updates = [ordered]@{
            last_install       = $read.LastInstall
            last_install_title = $read.LastInstallTitle
            reboot_pending     = [bool]$pending
        }
        $now.updates = [ordered]@{
            failed_30d = $read.Failed30d
        }
        # The updates waiting, as Windows' last search left them (none of ours: at once, no network), by Windows
        # Update's id, each with its kind and whether wmanager installs it (v1.1, requirement 15;
        # lib\WindowsUpdate.ps1); at most 100, those it installs first. On its own: one that can't be read leaves the
        # rest of the section (no "waiting": unknown, not none), its error said
        try {
            $drivers = Test-WmUpdateDriversOn
            $infos = @(foreach ($u in @(Find-WmUpdates)) {
                $id = [string]$u.Identity.UpdateID
                if ($id) { [pscustomobject]@{ Id = $id; Info = ConvertTo-WmUpdateInfo $u -Drivers:$drivers } }
            })
            $waiting = [ordered]@{}
            foreach ($x in @($infos | Sort-Object { -not $_.Info.wanted } | Select-Object -First 100)) { $waiting[$x.Id] = $x.Info }
            $now.updates.last_search = Get-WmUpdateLastSearch
            $now.updates.waiting = $waiting
        } catch {
            $now.updates.waiting_error = ([string]$_.Exception.Message).Trim()
        }
    }

    & $section 'defender' {
        $s = Get-MpComputerStatus
        $since = (Get-Date).AddDays(-30)
        $detections = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt $since })
        # Defender reports 4294967295 (UInt32 max) for "never"
        $never = [uint32]::MaxValue
        $sigAge = $s.AntivirusSignatureAge; if ($sigAge -eq $never) { $sigAge = $null }
        $scanAge = $s.QuickScanAge; if ($scanAge -eq $never) { $scanAge = $null }
        $products = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction SilentlyContinue |
                      Sort-Object displayName)
        $av = @($products | ForEach-Object { [string]$_.displayName })
        # Each with its state, by name (v1.2: the compliance report's other antivirus, on and up to date; by name, as
        # the server keeps no list of objects)
        $avState = [ordered]@{}
        foreach ($p in $products) {
            $name = ([string]$p.displayName).Trim()
            if ($name -and -not $avState.Contains($name)) { $avState[$name] = ConvertFrom-WmAvProductState $p.productState }
        }
        $inv.defender = [ordered]@{
            antivirus_products = $av
            antivirus          = $avState
            mode               = [string]$s.AMRunningMode
            realtime           = [bool]$s.RealTimeProtectionEnabled
            tamper_protection  = [bool]$s.IsTamperProtected
        }
        $now.defender = [ordered]@{
            signature_age_days  = $sigAge
            quick_scan_age_days = $scanAge
            detections_30d      = $detections.Count
        }
    }

    & $section 'bitlocker' {
        $ns = 'root\cimv2\Security\MicrosoftVolumeEncryption'
        # A method that fails (a locked drive) returns its error code rather than throwing: an error of that drive
        $call = {
            param($Volume, [string]$Method, [hashtable]$Arguments = @{})
            $r = Invoke-WmCimMethod -InputObject $Volume -MethodName $Method -Arguments $Arguments
            if ($r.ReturnValue -ne 0) { throw ('{0}: 0x{1:X8}' -f $Method, [uint32]$r.ReturnValue) }
            $r
        }
        $out = [ordered]@{}
        # Removable drives (BitLocker To Go) are left out: they may be an employee's own (decided 2026-12-05)
        foreach ($v in @(Get-CimInstance -Namespace $ns -ClassName Win32_EncryptableVolume |
                         Where-Object { $_.DriveLetter -and $_.VolumeType -ne 2 } | Sort-Object DriveLetter)) {
            $letter = [string]$v.DriveLetter
            try {
                $method = & $call $v 'GetEncryptionMethod'
                $ids = & $call $v 'GetKeyProtectors' @{ KeyProtectorType = [uint32]0 }
                $protectors = foreach ($id in @($ids.VolumeKeyProtectorID | Where-Object { $_ })) {
                    $kind = & $call $v 'GetKeyProtectorType' @{ VolumeKeyProtectorID = $id }
                    [pscustomobject]@{ Id = $id; Kind = $kind.KeyProtectorType }
                }
                $out[$letter] = ConvertTo-WmBitLockerDrive -VolumeType $v.VolumeType -Protection $v.ProtectionStatus `
                    -Conversion $v.ConversionStatus -Method $method.EncryptionMethod -Protectors @($protectors)
            } catch {
                $errors["bitlocker/$letter"] = [string]$_.Exception.Message   # the server keeps what it had of the drive
            }
        }
        $inv.bitlocker = $out
    }

    & $section 'security' {
        $tpm = Get-WmInventoryValue { Get-Tpm }
        $tpmVersion = Get-WmInventoryValue { ((Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm).SpecVersion -split ',')[0].Trim() }
        $secureBoot = Get-WmInventoryValue { if (Confirm-SecureBootUEFI) { 'on' } else { 'off' } }
        if (-not $secureBoot) { $secureBoot = 'unsupported' }   # legacy BIOS
        # ActiveStore: what is in force, including group policy and MDM, not only the local settings
        $firewall = Get-WmInventoryValue {
            $f = [ordered]@{}
            foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore | Sort-Object Name)) { $f[[string]$p.Name] = ([string]$p.Enabled -eq 'True') }
            $f
        }
        $uac = Get-WmInventoryValue { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA -eq 1 }
        $inv.security = [ordered]@{
            tpm_present = $(if ($tpm) { [bool]$tpm.TpmPresent } else { $null })
            tpm_ready   = $(if ($tpm) { [bool]$tpm.TpmReady } else { $null })
            tpm_version = $tpmVersion
            secure_boot = $secureBoot
            firewall    = $firewall
            uac         = $uac
            # lib\Isolation.ps1's record: the firewall lets through only the server, DNS, DHCP and RustDesk
            isolated    = (Test-Path -LiteralPath (Join-Path $script:WmStateDir 'isolation.json') -PathType Leaf)
        }
    }

    & $section 'local_admins' { $inv.local_admins = @(Get-WmLocalAdmins) }
    & $section 'local_accounts' { $inv.local_accounts = Get-WmLocalAccounts -Errors $errors }
    & $section 'last_user' { $inv.last_user = Get-WmLastUser }
    & $section 'programs' { $inv.programs = ConvertTo-WmProgramList -Entries @(Get-WmProgramEntries) }
    # The Chocolatey packages installed, by id in lower case: their versions (v1.1, requirement 32: the panel's versions
    # of the packages per group). Chocolatey 2 lists them (1.x lists its feed instead); without it, the section's error
    & $section 'packages' { $inv.packages = Get-WmPackageInventory }
    # The public keys of the computer's WireGuard tunnels, by the tunnel's name (v1.1, requirement 40; the library's
    # vpn-wireguard: the computer's own key, for an administrator to add on the server)
    & $section 'wireguard' {
        $dir = Join-Path $script:WmStateDir 'wireguard'
        $keys = [ordered]@{}
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*.pub' -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
            $keys[$f.BaseName] = ([IO.File]::ReadAllText($f.FullName)).Trim()
        }
        if ($keys.Count) { $inv.wireguard = $keys }
    }
    & $section 'user_programs' {
        $u = Get-WmUserProgramEntries
        $up = [ordered]@{}
        foreach ($folder in $u.Profiles.Keys) { $up[$folder] = ConvertTo-WmProgramList -Entries @($u.Profiles[$folder]) }
        $inv.user_programs = $up
        # A profile not signed in: the server keeps its programs as it last had them (an error of its path)
        foreach ($folder in $u.NotRead) { $errors["user_programs/$folder"] = 'not signed in: its programs as last read' }
    }

    & $section 'physical_disks' {
        $disks = [ordered]@{}; $wear = [ordered]@{}
        foreach ($d in @(Get-PhysicalDisk | Sort-Object DeviceId)) {
            $name = '{0} ({1})' -f ([string]$d.FriendlyName).Trim(), $d.DeviceId
            $r = $null
            try { $r = $d | Get-StorageReliabilityCounter } catch { }
            $disks[$name] = [ordered]@{
                media   = [string]$d.MediaType
                size_gb = Get-WmGb $d.Size
                health  = [string]$d.HealthStatus
                status  = (@($d.OperationalStatus) -join ', ')
            }
            $wear[$name] = [ordered]@{
                temperature_c  = $r.Temperature
                wear_pct       = $r.Wear
                power_on_hours = $r.PowerOnHours
                read_errors    = $r.ReadErrorsUncorrected
            }
        }
        $inv.physical_disks = $disks
        $now.physical_disks = $wear
    }

    & $section 'battery' {
        if (-not (Get-CimInstance Win32_Battery)) { return }   # a desktop: none
        # Not every laptop provides these classes ("Not supported"); each value on its own
        $design = Get-WmInventoryValue { @(Get-CimInstance -Namespace 'root\wmi' -ClassName BatteryStaticData)[0].DesignedCapacity }
        $full   = Get-WmInventoryValue { @(Get-CimInstance -Namespace 'root\wmi' -ClassName BatteryFullChargedCapacity)[0].FullChargedCapacity }
        $cycles = Get-WmInventoryValue { @(Get-CimInstance -Namespace 'root\wmi' -ClassName BatteryCycleCount)[0].CycleCount }
        $health = $null
        if ($design -and $full) { $health = [math]::Round(100 * $full / $design) }
        $inv.battery = [ordered]@{ design_mwh = $design }
        $now.battery = [ordered]@{ full_charge_mwh = $full; health_pct = $health; cycles = $cycles }
    }

    & $section 'activation' {
        # Windows' own licence (Windows' application id, not an add-on's such as an ESU key, which shares it): licensed
        # or not, and its channel (Retail, OEM, Volume...). None found is an error of the section, not "not licensed"
        $products = @(Get-CimInstance -ClassName SoftwareLicensingProduct -Property LicenseStatus, ProductKeyChannel, Name -Filter `
            "ApplicationID = '55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL AND LicenseIsAddon = FALSE")
        if ($products.Count -eq 0) { throw 'no licence of Windows found' }
        $licensed = @($products | Where-Object { $_.LicenseStatus -eq 1 })
        $p = @($licensed + $products)[0]
        $inv.activation = [ordered]@{ licensed = ($licensed.Count -gt 0); channel = [string]$p.ProductKeyChannel; product = [string]$p.Name }
    }

    & $section 'certificates' {
        # The computer's own certificates (LocalMachine\My: a VPN's, Wi-Fi's, a service's), by thumbprint, with when
        # each expires; the 50 that expire first, without those expired over 30 days ago (leftovers many computers
        # keep, which would mark it for good and push out one about to expire)
        $certs = [ordered]@{}
        $since = (Get-Date).AddDays(-30)
        foreach ($c in @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My' | Where-Object { $_.NotAfter -gt $since } |
                         Sort-Object NotAfter | Select-Object -First 50)) {
            $certs[[string]$c.Thumbprint] = [ordered]@{ subject = [string]$c.Subject; issuer = [string]$c.Issuer
                not_after = $c.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
        }
        $inv.certificates = $certs
    }

    [ordered]@{
        version   = 1
        at        = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        inventory = $inv
        now       = $now
        errors    = $errors
    }
}

# Once in -Hours on a computer with wmanager-agent: the report in state\inventory.json, whole (written as .tmp, then
# renamed), for the agent to give the server. $true when it was written.
function Invoke-WmInventory {
    param([int]$Hours = 20)
    if (-not (Test-WmAgentMode)) { return $false }
    $file = $script:WmInventoryFile
    if ((Test-Path -LiteralPath $file) -and (Get-Item -LiteralPath $file).LastWriteTime -gt (Get-Date).AddHours(-$Hours)) { return $false }
    $report = Get-WmInventory
    New-Item -ItemType Directory -Force -Path (Split-Path $file) | Out-Null
    $json = $report | ConvertTo-Json -Depth 8 -Compress
    [IO.File]::WriteAllText("$file.tmp", $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath "$file.tmp" -Destination $file -Force
    foreach ($name in $report.errors.Keys) {
        if ($name -like 'user_programs/*') { continue }   # a profile not signed in: as it should be, no warning
        Write-WmLog -Key 'managed.inventory_failed' -Arguments @($name, $report.errors[$name]) -Level warn
    }
    $true
}
