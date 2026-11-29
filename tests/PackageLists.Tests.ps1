# The package lists' cases shared with the panel (tests/fixtures/package-lists.json, internal/pkglist in Go): the
# payload must read and join them as the panel shows them. Platform-neutral: runs on Linux in CI too. To run
# (Pester 5):
#   Invoke-Pester ./tests/PackageLists.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path (Join-Path $root 'lib') 'Lang.ps1')
    . (Join-Path (Join-Path $root 'lib') 'Groups.ps1')
    Initialize-WmLanguage -Lang 'en'
    # Merge-WmRequirements reports through these (on a computer, to the log): kept as package|from|by|conflict
    function Write-WmManagedNote {
        param([string]$Key, [object[]]$Arguments = @())
        if ($Key -eq 'managed.package_group_replaces') { [void]$script:notes.Add("$($Arguments[0])|?|$($Arguments[1])|False") }
    }
    function Write-WmManagedWarning {
        param([string]$Key, [object[]]$Arguments = @())
        if ($Key -eq 'managed.package_conflict') { [void]$script:notes.Add("$($Arguments[0])|$($Arguments[1])|$($Arguments[2])|True") }
    }
    $script:cases = Get-Content -LiteralPath (Join-Path (Join-Path $PSScriptRoot 'fixtures') 'package-lists.json') -Raw -Encoding UTF8 |
        ConvertFrom-Json

    # A package as the fixtures write it: the fields left out empty, false or none
    function ConvertTo-Expected {
        param($Package)
        $list = if ($null -eq $Package.args) { @() } else { @($Package.args) }
        return ('{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f $Package.name, [string]$Package.version, [bool]$Package.pinned,
            [bool]$Package.noupdate, [string]$Package.signer, ($list -join [char]0x1F), [int]$Package.line)
    }
    function ConvertTo-Got {
        param($Item)
        return ('{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f $Item.Name, [string]$Item.Version, [bool]$Item.Pinned,
            [bool]$Item.NoUpdate, [string]$Item.Signer, (@($Item.ExtraArgs) -join [char]0x1F), [int]$Item.Line)
    }
}

Describe 'The package lists shared with the panel' {
    It 'has the cases' {
        @($script:cases.parse).Count | Should -BeGreaterThan 20
        @($script:cases.merge).Count | Should -BeGreaterThan 3
    }

    It 'reads each list as the panel does' {
        foreach ($c in $script:cases.parse) {
            if ($c.error) {
                $key = $null; $line = $null; $value = $null
                try { $null = ConvertFrom-WmRequirements -Text $c.text } catch {
                    $key = $_.Exception.Data['WmText'].Key
                    $line = $_.Exception.Data['WmText'].Arguments[0]
                    $value = [string]$_.Exception.Data['WmText'].Arguments[1]
                }
                $key | Should -BeExactly ('choco.line_' + $c.error.kind) -Because $c.name
                $line | Should -Be $c.error.line -Because $c.name
                if ($c.error.value) { $value | Should -BeExactly $c.error.value -Because $c.name }
                continue
            }
            $items = ConvertFrom-WmRequirements -Text $c.text   # one array, not each item
            $got = @($items | ForEach-Object { ConvertTo-Got $_ })
            $want = @($c.packages | ForEach-Object { ConvertTo-Expected $_ })
            # exactly: Should -Be would take PL and pl as the same
            ($got -join "`n") | Should -BeExactly ($want -join "`n") -Because $c.name
        }
    }

    It 'joins lists as the panel does' {
        foreach ($c in $script:cases.merge) {
            $script:notes = New-Object 'System.Collections.Generic.List[string]'
            $lists = @($c.lists | ForEach-Object {
                $items = ConvertFrom-WmRequirements -Text $_.text
                @{ Label = $_.label; IsGroup = [bool]$_.group; Items = $items } })
            $merged = Merge-WmRequirements -Lists $lists
            $got = @($merged | ForEach-Object { ConvertTo-Got $_ })
            $want = @($c.packages | ForEach-Object { ConvertTo-Expected $_ })
            ($got -join "`n") | Should -BeExactly ($want -join "`n") -Because $c.name
            # The payload names no list a group's line replaces: only the package and the group are compared then
            $wantNotes = @($c.notes | ForEach-Object {
                if ($_.conflict) { "$($_.package)|$($_.from)|$($_.by)|True" } else { "$($_.package)|?|$($_.by)|False" } })
            ($script:notes -join "`n") | Should -BeExactly ($wantNotes -join "`n") -Because $c.name
        }
    }
}
