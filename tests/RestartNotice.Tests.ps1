# The restart's notice (Show-RestartNotice.ps1, v1.1, requirement 34): its functions, without its window.
BeforeAll {
    $script = Join-Path $PSScriptRoot '..\Show-RestartNotice.ps1'
    $choice = Join-Path ([IO.Path]::GetTempPath()) ('wm-choice-' + [guid]::NewGuid() + '.txt')
    . $script -RestartAt '2026-12-04T17:15:00Z' -ChoiceFile $choice -NoWindow
}
AfterAll { Remove-Item -LiteralPath $choice -Force -ErrorAction SilentlyContinue }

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
    It 'tells the agent one of four choices only' {
        Write-WmChoice -File $choice -Choice '1h'
        Get-Content -LiteralPath $choice -Raw | Should -Be '1h'
        { Write-WmChoice -File $choice -Choice 'never' } | Should -Throw
    }
    It 'has its texts in every language' {
        foreach ($l in @('en', 'pl', 'de', 'fr', 'es', 'it', 'nl', 'pt', 'cs', 'ro')) {
            $t = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot "..\lang\$l\Notify.psd1")
            foreach ($k in @('notice.title', 'notice.left', 'notice.text', 'notice.deadline', 'notice.no_postpone', 'notice.now',
                    'notice.1h', 'notice.4h', 'notice.next', 'notice.confirm')) {
                $t[$k] | Should -Not -BeNullOrEmpty -Because "$l $k"
            }
        }
    }
}
