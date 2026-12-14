# The payload's function names: one definition each across lib\*.ps1 and the scripts that load them, so a file loaded
# later can't replace another's function (a parameter it doesn't take would break every call). A library script runs
# alone, loading lib: none of its functions may be named as one of lib's. Platform-neutral: runs on Linux in CI too.
# To run (Pester 5):
#   Invoke-Pester ./tests/Functions.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    # Each function a file defines (nested ones too), as name|file
    function Get-Definitions {
        param([string[]]$Files)
        foreach ($file in $Files) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
            if ($errors.Count -gt 0) { throw "$file doesn't parse: $($errors[0].Message)" }
            $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
                ForEach-Object { [pscustomobject]@{ Name = $_.Name.ToLowerInvariant(); File = (Split-Path $file -Leaf) } }
        }
    }
    $script:payload = @(Get-Definitions -Files @(
        @(Get-ChildItem -LiteralPath (Join-Path $root 'lib') -Filter '*.ps1') + @(Get-ChildItem -LiteralPath $root -Filter '*.ps1') |
            ForEach-Object { $_.FullName }))
    $script:library = @(Get-ChildItem -LiteralPath (Join-Path $root 'library') -Filter '*.ps1' -Recurse |
        ForEach-Object { Get-Definitions -Files @($_.FullName) })
}

Describe 'The payload''s functions' {
    It 'finds them' {
        $script:payload.Count | Should -BeGreaterThan 100
    }

    It 'defines each name once in lib and the scripts that load it' {
        $twice = @($script:payload | Group-Object Name | Where-Object { $_.Count -gt 1 } |
            ForEach-Object { '{0} ({1})' -f $_.Name, (($_.Group | ForEach-Object { $_.File }) -join ', ') })
        $twice | Should -BeNullOrEmpty
    }

    It 'names no library script''s function as one of lib''s' {
        $names = @($script:payload | ForEach-Object { $_.Name })
        $clash = @($script:library | Where-Object { $names -contains $_.Name } | ForEach-Object { '{0} ({1})' -f $_.Name, $_.File })
        $clash | Should -BeNullOrEmpty
    }
}
