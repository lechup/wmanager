# Tests for lib\Groups.ps1's account names (the group tool and its tests went with the management source, stage 7b).
# Platform-neutral: runs on Linux in CI.
# To run (Pester 5):
#   Invoke-Pester ./tests/Groups.Tests.ps1

BeforeAll {
    $script:root = Split-Path $PSScriptRoot -Parent
}

Describe 'Test-WmAccountName' {
    BeforeAll { . (Join-Path (Join-Path $script:root 'lib') 'Groups.ps1') }
    It 'takes plain local account names' {
        foreach ($n in @('it-admin', 'Admin2', 'office.admin', 'a', 'x_y', '12345678901234567890')) { Test-WmAccountName $n | Should -BeTrue -Because $n }
    }
    It 'refuses names other tools or languages would trip on' {
        foreach ($n in @('', 'bad name', '-admin', '.admin', 'admin.', 'a\b', 'a@b', 'ąbc', '123456789012345678901')) { Test-WmAccountName $n | Should -BeFalse -Because $n }
    }
}
