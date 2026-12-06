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
    # A stand-in for the agent: it records each call, and ends with the exit code in the file "code"
    $script:agent = Join-Path $TestDrive 'agent.ps1'
    Set-Content -Path $script:agent -Value @'
Add-Content -Path (Join-Path $PSScriptRoot 'calls.txt') -Value ($args -join ' ')
exit [int](Get-Content (Join-Path $PSScriptRoot 'code'))
'@
    function script:Protector($id, $type) { [pscustomobject]@{ KeyProtectorId = $id; KeyProtectorType = $type } }
}

Describe 'Invoke-WmBitLockerNewKey' {
    BeforeEach {
        Remove-Item (Join-Path $TestDrive 'calls.txt') -ErrorAction SilentlyContinue
        Set-Content (Join-Path $TestDrive 'code') '0'
        $script:added = @{}
        Mock Get-CimInstance -ParameterFilter { $ClassName -eq 'Win32_EncryptableVolume' } {
            [pscustomobject]@{ DriveLetter = 'C:'; VolumeType = 0 }
            [pscustomobject]@{ DriveLetter = 'D:'; VolumeType = 1 }
            [pscustomobject]@{ DriveLetter = 'E:'; VolumeType = 2 }   # a stick: left alone
            [pscustomobject]@{ DriveLetter = 'F:'; VolumeType = 1 }
        }
        Mock Get-BitLockerVolume {
            [pscustomobject]@{ MountPoint = 'D:'; VolumeType = 'Data'; KeyProtector = @((Protector '{OLD-D}' 'RecoveryPassword')) }
            [pscustomobject]@{ MountPoint = 'C:'; VolumeType = 'OperatingSystem'; KeyProtector = @((Protector '{TPM}' 'Tpm'), (Protector '{OLD-C}' 'RecoveryPassword')) }
            [pscustomobject]@{ MountPoint = 'E:'; VolumeType = 'Data'; KeyProtector = @((Protector '{OLD-E}' 'RecoveryPassword')) }
            [pscustomobject]@{ MountPoint = 'F:'; VolumeType = 'Data'; KeyProtector = @() }   # no BitLocker: left alone
        }
        Mock Add-BitLockerKeyProtector {
            $script:added[$MountPoint] = $true
            $letter = $MountPoint.Substring(0, 1)
            [pscustomobject]@{ MountPoint = $MountPoint; KeyProtector = @((Protector "{OLD-$letter}" 'RecoveryPassword'), (Protector "{NEW-$letter}" 'RecoveryPassword')) }
        }
        Mock Remove-BitLockerKeyProtector { }
    }

    It 'adds a new key on each fixed drive with one, gives them, then removes the older, saying ids only' {
        $out = @(Invoke-WmBitLockerNewKey -AgentExe $script:agent)
        $out[-1] | Should -Be 0
        @($script:added.Keys | Sort-Object) | Should -Be @('C:', 'D:')
        Should -Invoke Remove-BitLockerKeyProtector -Times 1 -Exactly -ParameterFilter { $MountPoint -eq 'C:' -and $KeyProtectorId -eq '{OLD-C}' }
        Should -Invoke Remove-BitLockerKeyProtector -Times 1 -Exactly -ParameterFilter { $MountPoint -eq 'D:' -and $KeyProtectorId -eq '{OLD-D}' }
        Should -Invoke Remove-BitLockerKeyProtector -Times 2 -Exactly
        @(Get-Content (Join-Path $TestDrive 'calls.txt')) | Should -Be @('bitlocker-keys -lang en', 'bitlocker-keys -lang en')
        ($out -join "`n") | Should -Match 'C: new recovery key \{NEW-C\}; removed \{OLD-C\}'
    }

    It 'keeps the older keys when the server doesn''t hold the new ones' {
        Set-Content (Join-Path $TestDrive 'code') '1'
        $out = @(Invoke-WmBitLockerNewKey -AgentExe $script:agent)
        $out[-1] | Should -Be 1
        ($out -join "`n") | Should -Match 'the older ones are kept'
        Should -Invoke Remove-BitLockerKeyProtector -Times 0 -Exactly
        @(Get-Content (Join-Path $TestDrive 'calls.txt')).Count | Should -Be 1
    }

    It 'changes nothing on a computer without a recovery password' {
        Mock Get-BitLockerVolume { [pscustomobject]@{ MountPoint = 'C:'; VolumeType = 'OperatingSystem'; KeyProtector = @((Protector '{TPM}' 'Tpm')) } }
        $out = @(Invoke-WmBitLockerNewKey -AgentExe $script:agent)
        $out[-1] | Should -Be 0
        Should -Invoke Add-BitLockerKeyProtector -Times 0 -Exactly
        Test-Path (Join-Path $TestDrive 'calls.txt') | Should -BeFalse
    }
}
