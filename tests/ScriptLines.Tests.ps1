# The comment lines' cases shared with the panel (tests/fixtures/script-lines.json, internal/scriptlines in Go):
# the payload must read a script's secrets, run-as, time and events as the panel shows them. Platform-neutral:
# runs on Linux in CI too. To run (Pester 5):
#   Invoke-Pester ./tests/ScriptLines.Tests.ps1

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

    # Runs one case: what it gives, or the error's key and first argument. The text as the payload reads a file
    # ([IO.File]::ReadAllText): a BOM at its start taken off.
    function Invoke-Case {
        param([string]$Kind, $Case)
        $text = [string]$Case.text
        if ($text.StartsWith([string][char]0xFEFF, [StringComparison]::Ordinal)) { $text = $text.Substring(1) }
        $Case = [pscustomobject]@{ text = $text; every = $Case.every }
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
            $v = if ($Case.error.PSObject.Properties['value']) { [string]$Case.error.value } else { $null }
            return @{ Key = 'managed.' + $Case.error.kind; Value = $v }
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
    It 'reads <_> as the panel does' -ForEach @('secrets', 'run_as', 'at', 'events') {
        $kind = $_
        $cases = @($script:cases.$kind)
        $cases.Count | Should -BeGreaterThan 4
        foreach ($c in $cases) {
            if ($c.panel_only) { continue }   # the panel refuses it, where the payload's culture may read it
            $got = Invoke-Case $kind $c
            $want = Get-Want $kind $c
            if ($want -is [hashtable]) {
                $got | Should -BeLike ('error ' + $want.Key + '*') -Because $c.name
                if ($null -ne $want.Value) { $got | Should -BeExactly ('error ' + $want.Key + ' ' + $want.Value) -Because $c.name }
            } else {
                $got | Should -BeExactly $want -Because $c.name
            }
        }
    }
}
