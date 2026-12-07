# Tests for BitLocker's key change (lib\BitLocker.ps1, v1.2 requirement 27b). To run (Pester 5):
#   Invoke-Pester .\tests\BitLocker.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'lib\Common.ps1')
    . (Join-Path $root 'lib\BitLocker.ps1')
    # Not on Linux, nor on a Windows without BitLocker's module: stand-ins with the parameters the mocks filter on
    if (-not (Get-Command Get-CimInstance -CommandType Cmdlet -ErrorAction SilentlyContinue)) {
        function global:Get-CimInstance { param($ClassName, $Filter, $Namespace) }
    }
    foreach ($c in 'Get-BitLockerVolume', 'Add-BitLockerKeyProtector', 'Remove-BitLockerKeyProtector') {
        if (-not (Get-Command $c -ErrorAction SilentlyContinue)) {
            Set-Item "function:global:$c" { param($MountPoint, [switch]$RecoveryPasswordProtector, $KeyProtectorId) }
        }
    }
    # A stand-in for the agent: it records each call, and ends with the exit code of its call's line in "codes"
    $script:agent = Join-Path $TestDrive 'agent.ps1'
    Set-Content -Path $script:agent -Value @'
$calls = Join-Path $PSScriptRoot 'calls.txt'
Add-Content -Path $calls -Value ($args -join ' ')
$n = @(Get-Content $calls).Count
$codes = @(Get-Content (Join-Path $PSScriptRoot 'codes'))
exit [int]$codes[[math]::Min($n, $codes.Count) - 1]
'@
    function script:Volume($drive, $type, [string[]]$ids, $lock = 'Unlocked') {
        [pscustomobject]@{ MountPoint = $drive; VolumeType = $type; LockStatus = $lock
            KeyProtector = @($ids | ForEach-Object { [pscustomobject]@{ KeyProtectorId = $_; KeyProtectorType = $(if ($_ -like '*TPM*') { 'Tpm' } else { 'RecoveryPassword' }) } }) }
    }
    function script:Calls { @(Get-Content (Join-Path $TestDrive 'calls.txt') -ErrorAction SilentlyContinue) }
}

Describe 'Invoke-WmBitLockerNewKey' {
    BeforeEach {
        Remove-Item (Join-Path $TestDrive 'calls.txt') -ErrorAction SilentlyContinue
        Set-Content (Join-Path $TestDrive 'codes') '0'
        # The drives as BitLocker has them, changed by the mocks: C: the system drive, D: with two recovery passwords,
        # E: a stick (left alone), F: without BitLocker
        $script:vols = [ordered]@{ 'C:' = @('{TPM}', '{OLD-C}'); 'D:' = @('{OLD-D1}', '{OLD-D2}'); 'E:' = @('{OLD-E}'); 'F:' = @() }
        $script:types = @{ 'C:' = 'OperatingSystem'; 'D:' = 'Data'; 'E:' = 'Data'; 'F:' = 'Data' }
        $script:lock = @{}
        $script:failAdd = ''; $script:failRemove = ''; $script:n = 0
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_EncryptableVolume' } {
            [pscustomobject]@{ DriveLetter = 'C:'; VolumeType = 0 }
            [pscustomobject]@{ DriveLetter = 'D:'; VolumeType = 1 }
            [pscustomobject]@{ DriveLetter = 'E:'; VolumeType = 2 }
            [pscustomobject]@{ DriveLetter = 'F:'; VolumeType = 1 }
        }
        # The real cmdlets take MountPoint as a list (Windows), the stand-ins as a text (Linux): one drive's letter either way
        Mock Get-BitLockerVolume {
            $m = if ($MountPoint) { [string]@($MountPoint)[0] } else { '' }
            foreach ($d in @($script:vols.Keys)) {
                if (-not $m -or $m -eq $d) { Volume $d $script:types[$d] $script:vols[$d] $(if ($script:lock[$d]) { 'Locked' } else { 'Unlocked' }) }
            }
        }
        Mock Add-BitLockerKeyProtector {
            $m = [string]@($MountPoint)[0]
            if ($script:failAdd -eq $m) { throw "Add failed on $m (the test's)" }
            $script:vols[$m] = @($script:vols[$m]) + "{NEW-$($m.Substring(0, 1))}"
            Volume $m $script:types[$m] $script:vols[$m]
        }
        Mock Remove-BitLockerKeyProtector {
            $m = [string]@($MountPoint)[0]
            $id = [string]@($KeyProtectorId)[0]
            if ($script:failRemove -eq $id) { throw "This version of Windows doesn't support it (the test's)" }
            $script:vols[$m] = @($script:vols[$m] | Where-Object { $_ -ne $id })
        }
    }

    It 'adds a new key on each fixed drive with one, gives them, then removes every older one, saying ids only' {
        $out = @(Invoke-WmBitLockerNewKey -AgentExe $script:agent)
        $out[-1] | Should -Be 0
        $script:vols['C:'] | Should -Be @('{TPM}', '{NEW-C}')
        $script:vols['D:'] | Should -Be @('{NEW-D}')
        $script:vols['E:'] | Should -Be @('{OLD-E}')
        Calls | Should -Be @('bitlocker-keys -lang en', 'bitlocker-keys -lang en')
        ($out -join "`n") | Should -Match 'D: new recovery key \{NEW-D\}; removed \{OLD-D1\}, \{OLD-D2\}'
    }

    It 'keeps the older keys when the server doesn''t hold the new ones' {
        Set-Content (Join-Path $TestDrive 'codes') '1'
        $out = @(Invoke-WmBitLockerNewKey -AgentExe $script:agent)
        $out[-1] | Should -Be 1
        ($out -join "`n") | Should -Match 'the older ones are kept'
        Should -Invoke Remove-BitLockerKeyProtector -Times 0 -Exactly
        (Calls).Count | Should -Be 1
    }

    It 'changes nothing on a computer without a recovery password' {
        $script:vols = [ordered]@{ 'C:' = @('{TPM}') }
        $out = @(Invoke-WmBitLockerNewKey -AgentExe $script:agent)
        $out[-1] | Should -Be 0
        Should -Invoke Add-BitLockerKeyProtector -Times 0 -Exactly
        (Calls).Count | Should -Be 0
    }

    It 'adds nothing while a drive is locked' {
        $script:lock['D:'] = $true
        $out = @(Invoke-WmBitLockerNewKey -AgentExe $script:agent)
        $out[-1] | Should -Be 1
        ($out -join "`n") | Should -Match 'locked \(D:\)'
        Should -Invoke Add-BitLockerKeyProtector -Times 0 -Exactly
    }

    It 'gives a key added when a later one fails, and removes nothing' {
        $script:failAdd = 'D:'
        $out = @(Invoke-WmBitLockerNewKey -AgentExe $script:agent)
        $out[-1] | Should -Be 1
        ($out -join "`n") | Should -Match 'stopped, the older keys kept: Add failed on D:'
        (Calls).Count | Should -Be 1
        Should -Invoke Remove-BitLockerKeyProtector -Times 0 -Exactly
    }

    It 'says a key that couldn''t be removed, and ends with 1' {
        $script:failRemove = '{OLD-D1}'
        $out = @(Invoke-WmBitLockerNewKey -AgentExe $script:agent)
        $out[-1] | Should -Be 1
        ($out -join "`n") | Should -Match "\{OLD-D1\} couldn't be removed"
        ($out -join "`n") | Should -Match 'D: new recovery key \{NEW-D\}; removed \{OLD-D2\}'
        $script:vols['C:'] | Should -Be @('{TPM}', '{NEW-C}')
        (Calls).Count | Should -Be 2
    }

    It 'ends with 1 when the keys after the change aren''t given' {
        Set-Content (Join-Path $TestDrive 'codes') @('0', '1')
        $out = @(Invoke-WmBitLockerNewKey -AgentExe $script:agent)
        $out[-1] | Should -Be 1
        ($out -join "`n") | Should -Match "wasn't given the keys after the change"
    }
}
