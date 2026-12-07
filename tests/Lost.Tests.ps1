# Tests for a lost computer's steps on its system drive (agent/internal/winagent/lost.ps1, built into wmanager-agent;
# v1.2 requirement 30), against BitLocker and the registry kept in memory: Windows' own is the VM test's. To run
# (Pester 5):
#   Invoke-Pester .\tests\Lost.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'agent\internal\winagent\lost.ps1')
    # Not on Linux, nor on a Windows without BitLocker's module: stand-ins with the parameters the mocks filter on
    if (-not (Get-Command Get-CimInstance -CommandType Cmdlet -ErrorAction SilentlyContinue)) {
        function global:Get-CimInstance { param($ClassName, $Filter, $Namespace) }
    }
    foreach ($c in 'Get-BitLockerVolume', 'Add-BitLockerKeyProtector', 'Remove-BitLockerKeyProtector', 'Resume-BitLocker') {
        if (-not (Get-Command $c -ErrorAction SilentlyContinue)) {
            Set-Item "function:global:$c" { param($MountPoint, [switch]$RecoveryPasswordProtector, $KeyProtectorId, [switch]$TpmProtector) }
        }
    }
    $script:sysBefore = $env:SystemDrive
    if (-not $env:SystemDrive) { $env:SystemDrive = 'C:' }
    # The system drive as BitLocker has it, changed by the mocks
    function script:Volume {
        [pscustomobject]@{ MountPoint = 'C:'; VolumeType = 'OperatingSystem'; ProtectionStatus = $script:protection; VolumeStatus = $script:status
            KeyProtector = @($script:protectors.GetEnumerator() | ForEach-Object { [pscustomobject]@{ KeyProtectorId = $_.Key; KeyProtectorType = $_.Value } }) }
    }
    # A fixed data drive, D:, when $script:data holds its protectors
    function script:DataVolume {
        [pscustomobject]@{ MountPoint = 'D:'; VolumeType = 'Data'; ProtectionStatus = 'On'; VolumeStatus = 'FullyEncrypted'
            KeyProtector = @($script:data.GetEnumerator() | ForEach-Object { [pscustomobject]@{ KeyProtectorId = $_.Key; KeyProtectorType = $_.Value } }) }
    }
}

AfterAll { $env:SystemDrive = $script:sysBefore }

Describe 'A lost computer''s steps' {
    BeforeEach {
        $script:edition = 'Professional'
        $script:protection = 'On'; $script:status = 'FullyEncrypted'
        $script:protectors = [ordered]@{ '{tpm-1}' = 'Tpm'; '{aaaa-kept}' = 'RecoveryPassword'; '{bbbb-other}' = 'RecoveryPassword'
            '{cccc-usb}' = 'ExternalKey'; '{dddd-pass}' = 'Password' }
        $script:registry = @{}
        $script:resumed = 0; $script:noRemove = $false; $script:data = $null
        $script:bde = @{ Code = 0; Out = 'done' }; $script:bdeArgs = @()
        Mock Get-ItemProperty -ParameterFilter { $LiteralPath -like '*Windows NT\CurrentVersion' } { [pscustomobject]@{ EditionID = $script:edition } }
        Mock Get-ItemProperty -ParameterFilter { $LiteralPath -like '*FVE' } {
            # -Name is a list for Get-ItemProperty and Remove-ItemProperty: one name here
            $n = [string]@($Name)[0]
            if ($script:registry.ContainsKey($n)) { [pscustomobject]@{ $n = $script:registry[$n] } }
        }
        Mock Test-Path -ParameterFilter { $LiteralPath -like '*FVE' } { $true }
        Mock New-Item {}
        Mock New-ItemProperty { $script:registry[[string]@($Name)[0]] = $Value }
        Mock Remove-ItemProperty { $script:registry.Remove([string]@($Name)[0]) }
        # The real cmdlets take MountPoint as a list (Windows), the stand-ins as a text (Linux)
        Mock Get-BitLockerVolume {
            $m = if ($MountPoint) { [string]@($MountPoint)[0] } else { '' }
            if (-not $m -or $m -eq 'C:') { Volume }
            if ($script:data -and (-not $m -or $m -eq 'D:')) { DataVolume }
        }
        Mock Add-BitLockerKeyProtector {
            if ($RecoveryPasswordProtector) { $script:protectors['{eeee-new}'] = 'RecoveryPassword' }
            if ($TpmProtector) { $script:protectors['{tpm-2}'] = 'Tpm' }
        }
        Mock Remove-BitLockerKeyProtector {
            if ($script:noRemove) { return }
            if ([string]@($MountPoint)[0] -eq 'D:') { $script:data.Remove([string]$KeyProtectorId) } else { $script:protectors.Remove([string]$KeyProtectorId) }
        }
        Mock Resume-BitLocker { $script:resumed++; $script:protection = 'On' }
        Mock Invoke-WmManageBde { $script:bdeArgs = $Arguments; $script:bde.Out; $script:bde.Code }
    }

    It 'reads the drive: its protection, its recovery passwords in upper case, Windows Home' {
        $v = Get-WmLostVolume
        $v.protection | Should -Be 'on'
        $v.home | Should -BeFalse
        @($v.recovery_passwords) | Should -Be @('{AAAA-KEPT}', '{BBBB-OTHER}')
        $script:protection = 'Off'
        (Get-WmLostVolume).protection | Should -Be 'suspended'
        $script:protectors = [ordered]@{}   # device encryption waiting for its activation
        (Get-WmLostVolume).protection | Should -Be 'off'
        $script:protectors = [ordered]@{ '{tpm-1}' = 'Tpm' }; $script:status = 'FullyDecrypted'
        (Get-WmLostVolume).protection | Should -Be 'off'
        $script:edition = 'CoreSingleLanguage'
        (Get-WmLostVolume).home | Should -BeTrue
        $script:protectors = [ordered]@{ '{ffff-one}' = 'RecoveryPassword' }
        (ConvertTo-Json -InputObject (Get-WmLostVolume) -Compress) | Should -Match '"recovery_passwords":\["\{FFFF-ONE\}"\]'
    }

    It 'makes a recovery password: its id' {
        Add-WmLostRecoveryPassword | Should -Be '{EEEE-NEW}'
        Mock Add-BitLockerKeyProtector {}
        { Add-WmLostRecoveryPassword } | Should -Throw '*the new recovery password isn''t found*'
    }

    It 'removes every recovery password but those kept, the external keys and the passwords; the TPM stays' {
        Remove-WmLostProtectors -Keep @('{AAAA-KEPT}')
        @($script:protectors.Keys) | Should -Be @('{tpm-1}', '{aaaa-kept}')
        Should -Invoke Remove-BitLockerKeyProtector -Times 3 -Exactly
    }

    It 'removes nothing when a key to keep isn''t on the drive' {
        { Remove-WmLostProtectors -Keep @('{9999-GONE}') } | Should -Throw '*aren''t on the drive*'
        { Remove-WmLostProtectors -Keep @() } | Should -Throw '*aren''t on the drive*'
        Should -Invoke Remove-BitLockerKeyProtector -Times 0 -Exactly
    }

    It 'says when a key is left after its removal' {
        $script:noRemove = $true
        { Remove-WmLostProtectors -Keep @('{AAAA-KEPT}') } | Should -Throw '*keys left after their removal*'
    }

    It 'sets the message, then forces the recovery, checking its exit code' {
        Invoke-WmForceRecovery -Message 'Zadzwoń: +48 600 100 200 (ăâîșț)'
        $script:registry['RecoveryKeyMessageSource'] | Should -Be 2
        $script:registry['RecoveryKeyMessage'] | Should -Be 'Zadzwoń: +48 600 100 200 (ăâîșț)'
        $script:bdeArgs | Should -Be @('-forcerecovery', 'C:')
        $script:bde = @{ Code = -1; Out = 'BitLocker protection must be turned on to force a recovery' }
        { Invoke-WmForceRecovery -Message '' } | Should -Throw '*exit code -1*must be turned on*'
        $script:registry.ContainsKey('RecoveryKeyMessage') | Should -BeFalse
    }

    It 'unlocks for the found: the TPM back, protection on, the message removed' {
        $script:protectors = [ordered]@{ '{aaaa-kept}' = 'RecoveryPassword' }; $script:protection = 'Off'
        $script:registry = @{ RecoveryKeyMessageSource = 2; RecoveryKeyMessage = 'call us' }
        Unlock-WmLostVolume
        $script:protectors.Contains('{tpm-2}') | Should -BeTrue
        $script:resumed | Should -Be 1
        $script:registry.Count | Should -Be 0
        # With its TPM and protection on already: nothing more
        Unlock-WmLostVolume
        Should -Invoke Add-BitLockerKeyProtector -Times 1 -Exactly
        $script:resumed | Should -Be 1
    }

    It 'leaves the drive to its TPM for the wipe: put back when gone, every recovery password, external key and password removed' {
        $script:protectors = [ordered]@{ '{aaaa-kept}' = 'RecoveryPassword'; '{cccc-usb}' = 'ExternalKey'; '{dddd-pass}' = 'Password' }
        Clear-WmLostRecoveryPasswords
        @($script:protectors.Keys) | Should -Be @('{tpm-2}')
        # A drive without BitLocker: nothing to do
        $script:protectors = [ordered]@{}
        Clear-WmLostRecoveryPasswords
        Should -Invoke Add-BitLockerKeyProtector -Times 1 -Exactly
    }

    It 'puts the recovery environment back when it is off' {
        $script:winre = $false; $script:enabled = 0
        Mock Invoke-WmReagentc {
            if ($Arguments[0] -eq '/enable') { $script:enabled++; $script:winre = $script:turnsOn; 'done'; 0; return }
            if ($script:winre) { "Stan środowiska Windows RE: Enabled`r`nLokalizacja: \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE"; 0 }
            else { "Stan środowiska Windows RE: Disabled`r`nLokalizacja:"; 0 }
        }
        $script:turnsOn = $true
        Enable-WmRecoveryEnvironment
        $script:enabled | Should -Be 1
        Enable-WmRecoveryEnvironment   # on already: left
        $script:enabled | Should -Be 1
        $script:winre = $false; $script:turnsOn = $false
        { Enable-WmRecoveryEnvironment } | Should -Throw '*can''t be put back*'
    }

    It 'calls Windows'' wipe on MDM_RemoteWipe, refused without it' {
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'MDM_RemoteWipe' } { [pscustomobject]@{ InstanceID = 'RemoteWipe' } }
        Mock Invoke-WmWipeMethod {}
        Invoke-WmWipe
        Should -Invoke Invoke-WmWipeMethod -Times 1 -Exactly -ParameterFilter { $Instance.InstanceID -eq 'RemoteWipe' }
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'MDM_RemoteWipe' } {}
        { Invoke-WmWipe } | Should -Throw '*no MDM_RemoteWipe*'
    }

    It 'locks with a key never sent, the wipe''s fallback' {
        Lock-WmNeverSent
        @($script:protectors.Keys) | Should -Be @('{tpm-1}', '{eeee-new}')
        $script:bdeArgs | Should -Be @('-forcerecovery', 'C:')
        $script:registry.ContainsKey('RecoveryKeyMessage') | Should -BeFalse
    }

    It 'clears the fixed data drives'' recovery passwords and passwords for the wipe; their auto-unlock keys stay' {
        $script:data = [ordered]@{ '{d-rp}' = 'RecoveryPassword'; '{d-pass}' = 'Password'; '{d-auto}' = 'ExternalKey' }
        Clear-WmLostRecoveryPasswords
        @($script:data.Keys) | Should -Be @('{d-auto}')
        @($script:protectors.Keys) | Should -Be @('{tpm-1}')
    }

    It 'resumes a fully encrypted drive for the wipe, and keeps a drive''s own TPM protector (with a PIN)' {
        $script:protection = 'Off'
        $script:protectors = [ordered]@{ '{tpmpin-1}' = 'TpmPin'; '{aaaa-kept}' = 'RecoveryPassword' }
        Clear-WmLostRecoveryPasswords
        $script:resumed | Should -Be 1
        @($script:protectors.Keys) | Should -Be @('{tpmpin-1}')
        Should -Invoke Add-BitLockerKeyProtector -Times 0 -Exactly
    }
}
