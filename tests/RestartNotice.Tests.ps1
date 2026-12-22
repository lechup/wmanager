# The restart's notice (Show-RestartNotice.ps1, v1.1, requirement 34): its functions, without its window.
BeforeAll {
    $script = Join-Path $PSScriptRoot '..\Show-RestartNotice.ps1'
    . $script -RestartAt '2026-12-04T17:15:00Z' -NoWindow
}

Describe 'Show-RestartNotice' {
    It 'reads the agent''s times as UTC, shows them in local time' {
        $t = ConvertFrom-WmStamp '2026-12-04T17:15:00Z'
        $t.Kind | Should -Be ([DateTimeKind]::Local)
        $t.ToUniversalTime() | Should -Be ([datetime]::new(2026, 12, 4, 17, 15, 0, [DateTimeKind]::Utc))
        ConvertFrom-WmStamp '' | Should -BeNullOrEmpty
    }
    It 'shows the time left as minutes and seconds, never below zero' {
        Format-WmLeft ([TimeSpan]::new(0, 14, 32)) | Should -Be '14:32'
        Format-WmLeft ([TimeSpan]::new(1, 5, 0)) | Should -Be '65:00'
        Format-WmLeft ([TimeSpan]::FromSeconds(-5)) | Should -Be '00:00'
    }
    It 'tells the agent one of four choices only, as its exit code (the agent''s noticeChoices)' {
        Get-WmChoiceCode -Choice 'now' | Should -Be 10
        Get-WmChoiceCode -Choice '1h' | Should -Be 11
        Get-WmChoiceCode -Choice '4h' | Should -Be 12
        Get-WmChoiceCode -Choice 'next' | Should -Be 13
        { Get-WmChoiceCode -Choice 'never' } | Should -Throw
    }
    It 'words a BIOS update''s notices of their own (v1.4, part 33d-2)' {
        $k = Get-WmNoticeKeys
        $k.Text | Should -Be 'notice.text'
        $k.Until | Should -Be 'notice.no_postpone'
        (Get-WmNoticeKeys -Bios).Text | Should -Be 'notice.bios_text'
        (Get-WmNoticeKeys -Bios).Until | Should -Be 'notice.no_postpone'
        (Get-WmNoticeKeys -Bios -Final).Text | Should -Be 'notice.bios_final'
        (Get-WmNoticeKeys -Bios -Final).Until | Should -Be 'notice.bios_no_postpone'
        (Get-WmNoticeKeys -Bios -Installing).Text | Should -Be 'notice.bios_installing'
        (Get-WmNoticeKeys -Installing).Until | Should -BeNullOrEmpty
    }
    It 'has its texts in every language' {
        foreach ($l in @('en', 'pl', 'de', 'fr', 'es', 'it', 'nl', 'pt', 'cs', 'ro')) {
            $t = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot "..\lang\$l\Notify.psd1")
            foreach ($k in @('notice.title', 'notice.left', 'notice.text', 'notice.deadline', 'notice.no_postpone', 'notice.now',
                    'notice.1h', 'notice.4h', 'notice.next', 'notice.confirm', 'notice.bios_text', 'notice.bios_final',
                    'notice.bios_no_postpone', 'notice.bios_installing')) {
                $t[$k] | Should -Not -BeNullOrEmpty -Because "$l $k"
            }
        }
    }
}
