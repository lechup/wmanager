# Tests for the BIOS update (v1.4, part 33d-2): its install (Install-BiosUpdate.ps1), the single job bios-update and the
# scheduled update's fetch (lib\BiosUpdate.ps1). To run (Pester 5):
#   Invoke-Pester .\tests\BiosUpdate.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'Install-BiosUpdate.ps1') -Data 'none' -NoRun
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\WindowsUpdate.ps1')
    . (Join-Path $root 'lib\BiosUpdate.ps1')
    # Not on Linux, nor on a Windows without BitLocker's module: stand-ins with the parameters the mocks filter on
    foreach ($c in 'Get-BitLockerVolume', 'Suspend-BitLocker', 'Resume-BitLocker') {
        if (-not (Get-Command $c -ErrorAction SilentlyContinue)) {
            Set-Item "function:global:$c" { [CmdletBinding()] param($MountPoint, $RebootCount) }
        }
    }
    function script:Data($u) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($u | ConvertTo-Json))) }
    $script:prog = Join-Path $TestDrive 'Latitude_5X90_1.41.0.exe'
    Set-Content -LiteralPath $script:prog -Value 'a Dell BIOS'
    $script:dell = @{ maker = 'dell'; version = '1.41.0'; dir = $TestDrive; program = $script:prog; arguments = '/s /l=dup.log' }
}

Describe 'Install-BiosUpdate' {
    BeforeEach {
        Mock Get-WmPowerStatus { [pscustomobject]@{ Online = $true; Battery = $true; Percent = 80 } }
        # BitLocker's protection, as its cmdlets change it
        $global:WmTestBitLocker = @{ Status = 'On' }
        Mock Get-BitLockerVolume { [pscustomobject]@{ ProtectionStatus = $global:WmTestBitLocker.Status } }
        Mock Suspend-BitLocker { $global:WmTestBitLocker.Status = 'Off' }
        Mock Resume-BitLocker { $global:WmTestBitLocker.Status = 'On' }
        Mock Start-Process { [pscustomobject]@{ ExitCode = 2 } }
        Mock Invoke-WmDeviceFirmwareJob { [pscustomobject]@{ Found = 0; Installed = @(); Failed = @() } }
        Mock Get-WmPendingFirmware { @() }
        $script:WmBiosStarted = Get-Date
        Mock Enter-WmBiosLock { 'the lock' }
        Mock Exit-WmBiosLock { }
        Mock Remove-WmBiosPasswordForFlash { [pscustomobject]@{ Code = 0; Line = ''; Password = ''; Removed = $false } }
        Mock Restore-WmBiosPassword { 'the BIOS password set back' }
        Mock Enable-WmLenovoFlash { [pscustomobject]@{ Code = 0; Line = '' } }
    }
    It 'installs a Dell''s update on mains power, BitLocker suspended for one restart, waited for' {
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 0
        $out[0] | Should -Be 'installed 1.41.0 (dell''s exit code 2), BitLocker suspended for the restart'
        Should -Invoke Suspend-BitLocker -Times 1 -Exactly -ParameterFilter { $RebootCount -eq 1 }
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq $script:prog -and $ArgumentList -eq '/s /l=dup.log' -and $Wait -and $WorkingDirectory -eq $TestDrive
        }
        Should -Invoke Resume-BitLocker -Times 0 -Exactly
    }
    It 'installs Windows Update''s device firmware with the BIOS, its outcome not the BIOS''s' {
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[1] | Should -Be 'Windows Update offers no device firmware'
        Mock Invoke-WmDeviceFirmwareJob { [pscustomobject]@{ Found = 2; Installed = @('Dock firmware'); Failed = @('Disk firmware') } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 0
        $out[1] | Should -Be 'Windows Update''s device firmware installed: Dock firmware'
        $out[2] | Should -Be 'Windows Update''s device firmware not installed: Disk firmware'
        Mock Invoke-WmDeviceFirmwareJob { throw 'Windows Update''s service isn''t running' }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 0
        $out[1] | Should -Be 'Windows Update''s device firmware not installed: Windows Update''s service isn''t running'
        Mock Invoke-WmDeviceFirmwareJob { $null }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 0
        $out[1] | Should -Be 'Windows Update''s device firmware not installed: no answer in 15 minutes'
        Should -Invoke Invoke-WmDeviceFirmwareJob -ParameterFilter { $Minutes -eq 15 -and $EndMinutes -ge 20 }
        Mock Invoke-WmDeviceFirmwareJob { [pscustomobject]@{ Found = 1 } }   # nothing said of it
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 0
        $out.Count | Should -Be 2
        Mock Invoke-WmDeviceFirmwareJob { [pscustomobject]@{ Found = 1 }; [pscustomobject]@{ Found = 2 } }   # another shape
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 0
        $out.Count | Should -Be 3
        $out[1] | Should -BeLike 'Windows Update''s device firmware not installed: *'
    }
    It 'gives the device firmware only the install''s time left: none when too little' {
        $script:WmBiosStarted = (Get-Date).AddMinutes(-29.5)
        $null = Invoke-WmBiosUpdate -Data (Data $script:dell)
        Should -Invoke Invoke-WmDeviceFirmwareJob -Times 1 -Exactly -ParameterFilter { $Minutes -eq 5 -and $EndMinutes -eq 4 }
        $script:WmBiosStarted = (Get-Date).AddMinutes(-33)
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 0
        $out[1] | Should -Be 'Windows Update''s device firmware not installed: too little of the install''s time left'
        Should -Invoke Invoke-WmDeviceFirmwareJob -Times 1 -Exactly
    }
    It 'installs nothing while firmware Windows staged waits for a restart: the restart for it, tried in the next window (12)' {
        Mock Get-WmPendingFirmware { @('System Firmware') }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 12
        $out[0] | Should -Be 'not installed, firmware Windows staged waits for a restart (System Firmware)'
        Should -Invoke Start-Process -Times 0 -Exactly
        Should -Invoke Suspend-BitLocker -Times 0 -Exactly
    }
    It 'installs no device firmware when the BIOS isn''t installed' {
        foreach ($c in 7, 1) {
            Mock Start-Process ([scriptblock]::Create("[pscustomobject]@{ ExitCode = $c }"))
            $null = Invoke-WmBiosUpdate -Data (Data $script:dell)
        }
        Mock Get-WmPowerStatus { [pscustomobject]@{ Online = $false; Battery = $true; Percent = 80 } }
        $null = Invoke-WmBiosUpdate -Data (Data $script:dell)
        Should -Invoke Invoke-WmDeviceFirmwareJob -Times 0 -Exactly
    }
    It 'removes a Dell''s or an HP''s BIOS password for it, the lock held to the end; set back when nothing is installed' {
        Mock Remove-WmBiosPasswordForFlash { [pscustomobject]@{ Code = 0; Line = ''; Password = 'pw-ccccccccc'; Removed = $true } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 0
        $out[0] | Should -BeLike '*, the BIOS password removed for it (the computer''s own set after the restart)'
        Should -Invoke Restore-WmBiosPassword -Times 0 -Exactly
        Should -Invoke Exit-WmBiosLock -Times 1 -Exactly -ParameterFilter { $Lock -eq 'the lock' }
        Should -Invoke Remove-WmBiosPasswordForFlash -Times 1 -Exactly -ParameterFilter { $Maker -eq 'dell' }
        foreach ($c in 7, 1) {   # unchanged, failed
            Mock Start-Process ([scriptblock]::Create("[pscustomobject]@{ ExitCode = $c }"))
            $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
            $out | Should -Contain 'the BIOS password set back'
        }
        Should -Invoke Restore-WmBiosPassword -Times 2 -Exactly -ParameterFilter { $Maker -eq 'dell' -and $Password -eq 'pw-ccccccccc' }
        $out | Should -Not -Match 'pw-'
        Mock Start-Process { throw 'not a program' }   # not started
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 11
        $out | Should -Contain 'the BIOS password set back'
        Should -Invoke Exit-WmBiosLock -Times 4 -Exactly
    }
    It 'lets a Lenovo''s BIOS flash without its supervisor password: its setting changed (12), tried without (an older one)' {
        $lenovo = $script:dell.Clone()
        $lenovo.maker = 'lenovo'
        $line = 'the BIOS''s BIOSUpdateByEndUsers changed to let a flash go without its supervisor password: from the restart'
        Mock Enable-WmLenovoFlash ([scriptblock]::Create("[pscustomobject]@{ Code = 12; Line = '$($line.Replace("'", "''"))' }"))
        $out = @(Invoke-WmBiosUpdate -Data (Data $lenovo))
        $out[-1] | Should -Be 12
        $out[0] | Should -Be "not installed, $line"
        Should -Invoke Enable-WmLenovoFlash -Times 1 -Exactly -ParameterFilter { $Maker -eq 'lenovo' }
        Should -Invoke Start-Process -Times 0 -Exactly
        Should -Invoke Suspend-BitLocker -Times 0 -Exactly
        Should -Invoke Exit-WmBiosLock -Times 1 -Exactly
        Mock Enable-WmLenovoFlash { [pscustomobject]@{ Code = 11; Line = 'the BIOS asks for its supervisor password for a flash' } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $lenovo))
        $out[-1] | Should -Be 11
        $out[0] | Should -Be 'not installed, the BIOS asks for its supervisor password for a flash'
        Mock Enable-WmLenovoFlash { [pscustomobject]@{ Code = 0; Line = 'tried without the BIOS''s supervisor password (an older Lenovo?)' } }
        Mock Start-Process { [pscustomobject]@{ ExitCode = 0 } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $lenovo))
        $out[-1] | Should -Be 0
        $out[0] | Should -Be 'installed 1.41.0 (lenovo''s exit code 0), BitLocker suspended for the restart, tried without the BIOS''s supervisor password (an older Lenovo?)'
        Mock Start-Process { [pscustomobject]@{ ExitCode = 2 } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $lenovo))
        $out[-1] | Should -Be 1
        $out[0] | Should -BeLike 'the maker''s install failed (lenovo''s exit code 2), tried without*'
        Mock Remove-WmBiosPasswordForFlash { [pscustomobject]@{ Code = 10; Line = 'x'; Password = ''; Removed = $false } }
        (@(Invoke-WmBiosUpdate -Data (Data $script:dell)))[-1] | Should -Be 10
        Should -Invoke Enable-WmLenovoFlash -Times 4 -Exactly   # (not asked after the Dell's or HP's said no)
    }
    It 'installs nothing with a BIOS password change under way (10), one wmanager doesn''t hold (11), or the lock held' {
        Mock Remove-WmBiosPasswordForFlash { [pscustomobject]@{ Code = 10; Line = 'a change of the computer''s own BIOS password is under way'; Password = ''; Removed = $false } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 10
        $out[0] | Should -Be 'not installed, a change of the computer''s own BIOS password is under way, its notice again in the next window'
        Mock Remove-WmBiosPasswordForFlash { [pscustomobject]@{ Code = 11; Line = 'the BIOS has a password wmanager doesn''t hold'; Password = ''; Removed = $false } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 11
        $out[0] | Should -Be 'not installed, the BIOS has a password wmanager doesn''t hold'
        Mock Enter-WmBiosLock { $null }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 10
        $out[0] | Should -BeLike 'not installed, another run changes the BIOS password now*'
        Should -Invoke Start-Process -Times 0 -Exactly
        Should -Invoke Suspend-BitLocker -Times 0 -Exactly
        Should -Invoke Restore-WmBiosPassword -Times 0 -Exactly
    }
    It 'installs nothing off mains power or with its battery low: tried in the next window (10)' {
        Mock Get-WmPowerStatus { [pscustomobject]@{ Online = $false; Battery = $true; Percent = 80 } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 10
        $out[0] | Should -BeLike 'not installed, not on mains power*'
        Mock Get-WmPowerStatus { [pscustomobject]@{ Online = $true; Battery = $true; Percent = 30 } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 10
        $out[0] | Should -BeLike '*its battery at 30%, under 50%*'
        Should -Invoke Suspend-BitLocker -Times 0 -Exactly
        Should -Invoke Start-Process -Times 0 -Exactly
    }
    It 'takes a computer without a battery as on mains power, a charge not known as enough' {
        Mock Get-WmPowerStatus { [pscustomobject]@{ Online = $false; Battery = $false; Percent = -1 } }
        (@(Invoke-WmBiosUpdate -Data (Data $script:dell)))[-1] | Should -Be 0
        Mock Get-WmPowerStatus { [pscustomobject]@{ Online = $true; Battery = $true; Percent = -1 } }
        (@(Invoke-WmBiosUpdate -Data (Data $script:dell)))[-1] | Should -Be 0
    }
    It 'resumes BitLocker when the maker''s install changed nothing (11)' {
        Mock Start-Process { [pscustomobject]@{ ExitCode = 7 } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 11
        $out[0] | Should -Be 'the BIOS has a password (Dell''s password error) (dell''s exit code 7)'
        Should -Invoke Resume-BitLocker -Times 1 -Exactly
    }
    It 'says a failure after the maker''s install ran, BitLocker left suspended for the restart (1)' {
        Mock Start-Process { [pscustomobject]@{ ExitCode = 1 } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 1
        $out[0] | Should -Be 'the maker''s install failed (dell''s exit code 1)'
        Should -Invoke Resume-BitLocker -Times 0 -Exactly
    }
    It 'changes nothing when the maker''s install doesn''t start, or BitLocker can''t be suspended (11)' {
        Mock Start-Process { throw 'not a valid application' }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 11
        $out[0] | Should -BeLike 'not installed: *not a valid application*'
        Should -Invoke Resume-BitLocker -Times 1 -Exactly
        Mock Suspend-BitLocker { throw 'access denied' }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 11
        Should -Invoke Start-Process -Times 1 -Exactly
    }
    It 'leaves BitLocker as it is when its protection is off' {
        Mock Get-BitLockerVolume { [pscustomobject]@{ ProtectionStatus = 'Off' } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 0
        $out[0] | Should -Be 'installed 1.41.0 (dell''s exit code 2)'
        Should -Invoke Suspend-BitLocker -Times 0 -Exactly
    }
    It 'refuses a program that isn''t there, and passes no arguments when there are none' {
        $gone = $script:dell.Clone()
        $gone.program = Join-Path $TestDrive 'gone.exe'
        $out = @(Invoke-WmBiosUpdate -Data (Data $gone))
        $out[-1] | Should -Be 11
        Should -Invoke Start-Process -Times 0 -Exactly
        $bare = $script:dell.Clone()
        $bare.arguments = ''
        (@(Invoke-WmBiosUpdate -Data (Data $bare)))[-1] | Should -Be 0
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { -not $ArgumentList }
    }
    It 'restarts when BitLocker can''t be resumed after nothing was installed (1: the restart ends its suspension)' {
        Mock Resume-BitLocker { Write-Error 'the TPM is busy' }   # its module's error, not a terminating one
        Mock Start-Process { [pscustomobject]@{ ExitCode = 7 } }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 1
        $out[1] | Should -Be 'BitLocker not resumed (the TPM is busy): the restart ends its suspension'
        Mock Start-Process { throw 'not a valid application' }
        $global:WmTestBitLocker.Status = 'On'
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 1
        $out[0] | Should -BeLike 'not installed: *not a valid application*'
        Mock Resume-BitLocker { }   # said done, its protection still off
        $global:WmTestBitLocker.Status = 'On'
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 1
        $out[1] | Should -Be 'BitLocker not resumed (its protection still off): the restart ends its suspension'
    }
    It 'installs nothing when BitLocker''s protection isn''t suspended (11)' {
        Mock Suspend-BitLocker { Write-Error 'access denied' }
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 11
        $out[0] | Should -Be 'not installed: access denied'
        Mock Suspend-BitLocker { }   # said done, its protection still on
        $out = @(Invoke-WmBiosUpdate -Data (Data $script:dell))
        $out[-1] | Should -Be 11
        $out[0] | Should -Be 'not installed: BitLocker''s protection not suspended'
        Should -Invoke Start-Process -Times 0 -Exactly
    }
    It 'words an error without a message' {
        $r = [Management.Automation.ErrorRecord]::new([Exception]::new(''), 'x', 'NotSpecified', $null)
        Get-WmErrorWords $r | Should -Match '^Exception 0x[0-9A-F]{8}$'
    }
    It 'reads Windows'' power status as the agent does' {
        $p = ConvertTo-WmPowerStatus -Line 1 -Charge 1 -Life 0.8
        $p.Online | Should -BeTrue
        $p.Battery | Should -BeTrue
        $p.Percent | Should -Be 80
        $p = ConvertTo-WmPowerStatus -Line 0 -Charge 128 -Life 2.55   # no battery, its charge not known
        $p.Online | Should -BeFalse
        $p.Battery | Should -BeFalse
        $p.Percent | Should -Be -1
        $p = ConvertTo-WmPowerStatus -Line 0 -Charge 255 -Life 2.55   # its battery not known: there, off mains
        $p.Battery | Should -BeTrue
        Mock Get-WmPowerStatus { ConvertTo-WmPowerStatus -Line 0 -Charge 255 -Life 2.55 }
        Get-WmBiosPowerProblem | Should -Be 'not on mains power'
        Mock Get-WmPowerStatus { ConvertTo-WmPowerStatus -Line 255 -Charge 128 -Life 2.55 }
        Get-WmBiosPowerProblem | Should -BeNullOrEmpty
    }
    It 'reads each maker''s exit codes' {
        foreach ($c in 0, 2, 6) { Get-WmBiosOutcome -Maker 'dell' -Code $c | Should -Be 'installed' }
        foreach ($c in 3, 4, 5, 7, 8) { Get-WmBiosOutcome -Maker 'dell' -Code $c | Should -BeLike 'unchanged: *' }
        foreach ($c in 1, 10, -1) { Get-WmBiosOutcome -Maker 'dell' -Code $c | Should -Be 'failed' }
        Get-WmBiosOutcome -Maker 'hp' -Code 3010 | Should -Be 'installed'
        Get-WmBiosOutcome -Maker 'hp' -Code 0 | Should -Be 'installed'
        Get-WmBiosOutcome -Maker 'hp' -Code 2 | Should -Be 'failed'
        Get-WmBiosOutcome -Maker 'lenovo' -Code 0 | Should -Be 'installed'
        Get-WmBiosOutcome -Maker 'lenovo' -Code 1 | Should -Be 'installed'   # its packages' rc="0,1"
        Get-WmBiosOutcome -Maker 'lenovo' -Code 2 | Should -Be 'failed'
    }
}

Describe 'The firmware Windows staged, and Windows Update''s in a job' {
    BeforeAll {
        if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) {
            Set-Item 'function:global:Get-CimInstance' { [CmdletBinding()] param($ClassName, $Filter) }
        }
    }
    It 'names the firmware waiting for a restart (its device''s problem 14); none when it can''t be read' {
        Mock Get-CimInstance {
            [pscustomobject]@{ Name = 'System Firmware'; DeviceID = 'UEFI\RES_{AAAAAAAA-0000-0000-0000-000000000001}\0'; ConfigManagerErrorCode = 14 }
            [pscustomobject]@{ Name = $null; DeviceID = 'UEFI\RES_{B}'; ConfigManagerErrorCode = 14 }
            [pscustomobject]@{ Name = 'Device Firmware'; DeviceID = 'UEFI\RES_{C}'; ConfigManagerErrorCode = 0 }
        }
        Mock Get-WmEsrtVersions { @{ 'aaaaaaaa-0000-0000-0000-000000000001' = 65537 } }
        @(Get-WmPendingFirmware) | Should -Be @('System Firmware (UEFI\RES_{AAAAAAAA-0000-0000-0000-000000000001}\0, version 65537)', 'UEFI\RES_{B}')
        Should -Invoke Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_PnPEntity' -and $Filter -eq "PNPClass = 'Firmware'" }
        Mock Get-CimInstance { throw 'WMI not answering' }
        @(Get-WmPendingFirmware).Count | Should -Be 0
    }
    It 'runs Install-WmDeviceFirmware in a job of its own: what came of it, its failure, none past its time' {
        $lib = Join-Path $TestDrive 'fw-lib.ps1'
        $jobs = @(Get-Job).Count
        Set-Content -LiteralPath $lib -Value 'function Install-WmDeviceFirmware { [pscustomobject]@{ Found = 1; Installed = @("Dock firmware"); Failed = @() } }'
        $r = Invoke-WmDeviceFirmwareJob -Minutes 1 -Lib $lib
        $r.Found | Should -Be 1
        @($r.Installed) | Should -Be @('Dock firmware')
        Set-Content -LiteralPath $lib -Value 'function Install-WmDeviceFirmware { throw "no update service" }'
        { Invoke-WmDeviceFirmwareJob -Minutes 1 -Lib $lib } | Should -Throw '*no update service*'
        Set-Content -LiteralPath $lib -Value 'function Install-WmDeviceFirmware { Start-Sleep -Seconds 60; "late" }'
        $t = Get-Date
        Invoke-WmDeviceFirmwareJob -Minutes 0.05 -Lib $lib | Should -BeNullOrEmpty
        ((Get-Date) - $t).TotalSeconds | Should -BeLessThan 30
        @(Get-Job).Count | Should -Be $jobs
    }
}

Describe 'The single job bios-update' {
    BeforeEach {
        $script:calls = [Collections.Generic.List[string]]::new()
        Mock Invoke-WmAgentBiosUpdate {
            $script:calls.Add($Arguments -join ' ')
            switch ($Arguments[0]) {
                'mark' { [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ marked_at = '2026-12-22T10:00:00Z'; outcome = 'marked' }; Errors = '' } }
                'fetch' { [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ marked_at = '2026-12-22T10:00:00Z'; fetched = [pscustomobject]@{ version = '1.41.0' } }; Errors = '' } }
            }
        }
    }
    It 'marks the computer for its next window, fetching nothing' {
        $out = @(Invoke-WmBiosUpdateItem -When 'window')
        $out[-1] | Should -Be 0
        $out[0] | Should -BeLike 'Marked for the BIOS update: fetched at the start of the next maintenance window*'
        $script:calls -join ';' | Should -Be 'mark'
    }
    It 'marks it at once and fetches it in the job' {
        $out = @(Invoke-WmBiosUpdateItem -When 'now')
        $out[-1] | Should -Be 0
        $out[-2] | Should -BeLike 'Fetched and checked: BIOS 1.41.0*'
        $script:calls -join ';' | Should -Be 'mark now;fetch'
    }
    It 'says a fetch failing, its mark kept for the window' {
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'fetch' } {
            [pscustomobject]@{ ExitCode = 1; Record = [pscustomobject]@{ marked_at = '2026-12-22T10:00:00Z' }; Errors = 'wmanager-agent bios-update: the catalog: timeout' }
        }
        $out = @(Invoke-WmBiosUpdateItem -When 'now')
        $out[-1] | Should -Be 1
        $out -join "`n" | Should -BeLike '*Not fetched: wmanager-agent bios-update: the catalog: timeout*The mark is kept*'
    }
    It 'says the agent''s outcome when nothing newer is fetched' {
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'fetch' } {
            [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ outcome = 'the BIOS is the newest of its maker''s catalog: the mark dropped' }; Errors = '' }
        }
        $out = @(Invoke-WmBiosUpdateItem -When 'now')
        $out[-1] | Should -Be 0
        $out[-2] | Should -Be 'The agent: the BIOS is the newest of its maker''s catalog: the mark dropped'
    }
    It 'says the agent not answering, its lines kept' {
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'fetch' } { throw 'wmanager-agent bios-update gave no answer in 40 minutes' }
        $out = @(Invoke-WmBiosUpdateItem -When 'now')
        $out[-1] | Should -Be 1
        $out[0] | Should -Be 'Marked for the BIOS update at once: fetching it.'
        $out[1] | Should -Be 'Not fetched: wmanager-agent bios-update gave no answer in 40 minutes'
        $out[2] | Should -BeLike 'The mark is kept*'
        Mock Invoke-WmAgentBiosUpdate { throw 'wmanager-agent isn''t installed: the BIOS update needs it' }
        $out = @(Invoke-WmBiosUpdateItem -When 'window')
        $out[-1] | Should -Be 1
        $out[0] | Should -Be 'Not marked for the BIOS update: wmanager-agent isn''t installed: the BIOS update needs it'
    }
    It 'refuses another value, and says the agent refusing the mark' {
        $out = @(Invoke-WmBiosUpdateItem -When 'Now')
        $out[-1] | Should -Be 2
        Should -Invoke Invoke-WmAgentBiosUpdate -Times 0 -Exactly
        Mock Invoke-WmAgentBiosUpdate { [pscustomobject]@{ ExitCode = 1; Record = $null; Errors = 'runs as SYSTEM only' } }
        $out = @(Invoke-WmBiosUpdateItem -When 'window')
        $out[-1] | Should -Be 1
        $out[0] | Should -Be 'Not marked for the BIOS update: runs as SYSTEM only'
    }
}

Describe 'The scheduled update''s BIOS fetch' {
    BeforeAll {
        $script:config = @{ MaintenanceWindow = @{ start = '18:00'; end = '22:00'; days = @('Tuesday') } }
        $script:inWindow = [datetime]::new(2026, 12, 22, 18, 5, 0)   # a Tuesday
    }
    BeforeEach {
        Mock Write-WmLog { }
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'status' } {
            [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ marked_at = '2026-12-22T10:00:00Z' }; Errors = '' }
        }
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'fetch' } {
            [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ marked_at = '2026-12-22T10:00:00Z'; fetched_at = '2026-12-22T18:05:00Z'
                fetched = [pscustomobject]@{ version = '1.41.0' } }; Errors = '' }
        }
    }
    It 'fetches a marked update in the window, said in the log' {
        Invoke-WmBiosUpdateFetch -Config $script:config -At $script:inWindow
        Should -Invoke Invoke-WmAgentBiosUpdate -Times 1 -Exactly -ParameterFilter { $Arguments[0] -eq 'fetch' }
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'update.bios_update_fetched' -and $Arguments[0] -eq '1.41.0' }
    }
    It 'fetches nothing for an install that ran or runs' {
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'status' } {
            [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ marked_at = '2026-12-22T10:00:00Z'; installing_at = '2026-12-22T18:01:00Z'
                    fetched = [pscustomobject]@{ version = '1.41.0' } }; Errors = '' }
        }
        Invoke-WmBiosUpdateFetch -Config $script:config -At $script:inWindow
        Should -Invoke Invoke-WmAgentBiosUpdate -Times 0 -Exactly -ParameterFilter { $Arguments[0] -eq 'fetch' }
    }
    It 'does nothing outside the window or without a mark' {
        Invoke-WmBiosUpdateFetch -Config $script:config -At $script:inWindow.AddHours(-1)
        Should -Invoke Invoke-WmAgentBiosUpdate -Times 0 -Exactly
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'status' } {
            [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ outcome = 'installed 1.40.0' }; Errors = '' }
        }
        Invoke-WmBiosUpdateFetch -Config $script:config -At $script:inWindow
        Should -Invoke Invoke-WmAgentBiosUpdate -Times 0 -Exactly -ParameterFilter { $Arguments[0] -eq 'fetch' }
        Should -Invoke Write-WmLog -Times 0 -Exactly
    }
    It 'asks the agent again for one fetched before (kept, or fetched again, or too old), saying only a change' {
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'status' } {
            [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ marked_at = '2026-12-22T10:00:00Z'; fetched_at = '2026-12-22T18:05:00Z'
                    fetched = [pscustomobject]@{ version = '1.41.0' } }; Errors = '' }
        }
        Invoke-WmBiosUpdateFetch -Config $script:config -At $script:inWindow
        Should -Invoke Invoke-WmAgentBiosUpdate -Times 1 -Exactly -ParameterFilter { $Arguments[0] -eq 'fetch' }
        Should -Invoke Write-WmLog -Times 0 -Exactly
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'fetch' } {
            [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ marked_at = '2026-12-22T10:00:00Z'; fetched_at = '2026-12-29T18:05:00Z'
                    fetched = [pscustomobject]@{ version = '1.41.0' } }; Errors = '' }
        }
        Invoke-WmBiosUpdateFetch -Config $script:config -At $script:inWindow
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'update.bios_update_fetched' }
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'fetch' } {
            [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ outcome = 'dropped: not installed in 30 days (fetched 1.41.0)' }; Errors = '' }
        }
        Invoke-WmBiosUpdateFetch -Config $script:config -At $script:inWindow
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'update.bios_update_none' -and $Arguments[0] -like 'dropped: *' }
    }
    It 'warns of a fetch failing, and says the agent''s outcome when nothing was fetched' {
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'fetch' } {
            [pscustomobject]@{ ExitCode = 1; Record = $null; Errors = 'the catalog: timeout' }
        }
        Invoke-WmBiosUpdateFetch -Config $script:config -At $script:inWindow
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'update.bios_update_failed' -and $Level -eq 'warn' -and $Arguments[0] -eq 'the catalog: timeout' }
        Mock Invoke-WmAgentBiosUpdate -ParameterFilter { $Arguments[0] -eq 'fetch' } {
            [pscustomobject]@{ ExitCode = 0; Record = [pscustomobject]@{ outcome = 'no newer BIOS: the mark dropped' }; Errors = '' }
        }
        Invoke-WmBiosUpdateFetch -Config $script:config -At $script:inWindow
        Should -Invoke Write-WmLog -Times 1 -Exactly -ParameterFilter { $Key -eq 'update.bios_update_none' -and $Arguments[0] -eq 'no newer BIOS: the mark dropped' }
    }
}
