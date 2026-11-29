# The comment lines' cases shared with the panel (tests/fixtures/script-lines.json, internal/scriptlines in Go):
# the payload must read a script's secrets, run-as, time and events as the panel shows them. Platform-neutral:
# runs on Linux in CI too. To run (Pester 5):
#   Invoke-Pester ./tests/ScriptLines.Tests.ps1

BeforeDiscovery {
    # A culture whose time separator isn't a colon (Finnish on .NET's data, Danish or Indonesian elsewhere): the
    # payload must read the same under it
    $script:dotCulture = @('fi-FI', 'da-DK', 'id-ID') |
        Where-Object { [Globalization.CultureInfo]::GetCultureInfo($_).DateTimeFormat.TimeSeparator -ne ':' } |
        Select-Object -First 1
}

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path (Join-Path $root 'lib') 'Lang.ps1')
    . (Join-Path (Join-Path $root 'lib') 'Groups.ps1')
    Initialize-WmLanguage -Lang 'en'
    $script:cases = Get-Content -LiteralPath (Join-Path (Join-Path $PSScriptRoot 'fixtures') 'script-lines.json') -Raw -Encoding UTF8 |
        ConvertFrom-Json

    # What a function gives, as one string, the same for what the fixtures want
    function Format-Secrets { param($Names) return (@($Names) -join '|') }
    function Format-At { param($At) if ($null -eq $At) { return '' }; return '{0}|{1}|{2}' -f $At.time, (@($At.days) -join ','), $At.text }
    function Format-Events {
        param($Specs)
        $e = @($Specs.events | ForEach-Object { '{0}~{1}~{2}~{3}~{4}' -f $_.text, $_.name, $_.log, $_.id, $_.provider })
        return ($e -join '|') + '#' + $Specs.gap
    }

    # Runs one case: what it gives, or the error's key and first argument. The text read as the payload reads a
    # script: written to a file (its bytes, b64, or its text in UTF-8), then [IO.File]::ReadAllText.
    $script:file = Join-Path ([IO.Path]::GetTempPath()) ('wm-script-lines-' + [guid]::NewGuid().ToString('N') + '.ps1')
    function Invoke-Case {
        param([string]$Kind, $Case)
        $bytes = if ($Case.b64) { [Convert]::FromBase64String($Case.b64) } else { (New-Object System.Text.UTF8Encoding($false)).GetBytes([string]$Case.text) }
        [IO.File]::WriteAllBytes($script:file, $bytes)
        $Case = [pscustomobject]@{ text = [IO.File]::ReadAllText($script:file); every = $Case.every }
        try {
            switch ($Kind) {
                'secrets' { $r = Get-WmScriptSecretNames -Text $Case.text; return 'ok ' + (Format-Secrets $r) }
                'run_as'  { return 'ok ' + (Get-WmScriptRunAs -Text $Case.text) }
                'at'      { return 'ok ' + (Format-At (Get-WmJobAt -Text $Case.text -Every $Case.every)) }
                'events'  { return 'ok ' + (Format-Events (Get-WmEventSpecs -Text $Case.text)) }
            }
        } catch {
            $t = $_.Exception.Data['WmText']
            if (-not $t) { return 'exception ' + $_.Exception.Message }
            return 'error ' + $t.Key + ' ' + [string]@($t.Arguments)[0]
        }
    }
    function Get-Want {
        param([string]$Kind, $Case)
        if ($Case.error) {
            $v = if ($Case.error.PSObject.Properties['value']) { [string]$Case.error.value } else { '' }
            return 'error managed.' + $Case.error.kind + ' ' + $v
        }
        switch ($Kind) {
            'secrets' { return 'ok ' + (Format-Secrets $Case.want) }
            'run_as'  { return 'ok ' + $Case.want }
            'at'      { return 'ok ' + (Format-At $Case.want) }
            'events'  { return 'ok ' + (Format-Events $Case.want) }
        }
    }
}

Describe 'The comment lines shared with the panel' {
    AfterAll { Remove-Item -LiteralPath $script:file -ErrorAction SilentlyContinue }

    It 'has a culture whose time separator is not a colon (<Culture>)' -ForEach @(@{ Culture = $script:dotCulture }) {
        $Culture | Should -Not -BeNullOrEmpty
    }

    # In the invariant culture, and in one whose time separator isn't a colon: the payload reads the same
    It 'reads <Kind> as the panel does, in the culture <Culture>' -ForEach @(
        foreach ($culture in @('', $script:dotCulture)) { foreach ($kind in @('secrets', 'run_as', 'at', 'events')) { @{ Kind = $kind; Culture = $culture } } }
    ) {
        $before = [Threading.Thread]::CurrentThread.CurrentCulture
        [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo($Culture)
        try {
            if ($Culture) {   # the culture taken: its separator in a time written in it
                [datetime]::MinValue.ToString('HH:mm') | Should -Not -BeExactly '00:00'
            }
            $cases = @($script:cases.$Kind)
            $cases.Count | Should -BeGreaterThan 4
            foreach ($c in $cases) {
                if ($c.panel_only) { continue }   # the panel refuses it, where the payload's culture may read it
                Invoke-Case $Kind $c | Should -BeExactly (Get-Want $Kind $c) -Because $c.name
            }
        } finally {
            [Threading.Thread]::CurrentThread.CurrentCulture = $before
        }
    }
}
