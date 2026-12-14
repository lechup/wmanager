# Tests for the library's uninstall single job (library\once\uninstall.ps1, v1.3, 26c): the command line its task
# runs. Its function is read from the script (the rest of it registers the task).
# To run (Pester 5): Invoke-Pester .\tests\Uninstall.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    $file = Join-Path $root 'library\once\uninstall.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
    foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
        . ([scriptblock]::Create($f.Extent.Text))
    }
    $script:text = Get-Content -LiteralPath $file -Raw
}

Describe 'Get-UninstallCommand' {
    It 'runs the agent''s uninstall without asking, then deletes the task, each path quoted, for cmd.exe /s' {
        Get-UninstallCommand -Exe 'C:\Program Files\wmanager\wmanager-agent.exe' -Schtasks 'C:\Windows\System32\schtasks.exe' -Task 'wmanager-uninstall' |
            Should -BeExactly '/d /s /c ""C:\Program Files\wmanager\wmanager-agent.exe" uninstall -yes -lang en & "C:\Windows\System32\schtasks.exe" /Delete /TN "\wmanager-uninstall" /F"'
    }
    It 'refuses what cmd.exe would read as more than a path or a name' {
        foreach ($bad in @('C:\a"b\x.exe', 'C:\a&b\x.exe', 'C:\a|b\x.exe', 'C:\a%PATH%\x.exe', 'C:\a^b\x.exe', 'C:\a!b\x.exe', 'x.exe', '\\server\x.exe', "C:\a`r`nb.exe")) {
            { Get-UninstallCommand -Exe $bad -Schtasks 'C:\Windows\System32\schtasks.exe' -Task 't' } | Should -Throw '*not a path*'
            { Get-UninstallCommand -Exe 'C:\x.exe' -Schtasks $bad -Task 't' } | Should -Throw '*not a path*'
        }
        foreach ($bad in @('a b', 'a\b', 'a"b', 'a&b', '')) {
            { Get-UninstallCommand -Exe 'C:\x.exe' -Schtasks 'C:\y.exe' -Task $bad } | Should -Throw
        }
    }
}

Describe 'The script' {
    It 'registers its task through COM (the module is slow as SYSTEM) as SYSTEM, at the root, two minutes on, run when the computer is next on, and says it started' {
        $script:text | Should -Match "New-Object -ComObject Schedule.Service"
        $script:text | Should -Match "GetFolder\('\\'\)\.RegisterTaskDefinition\(\`$task, \`$def, 6, 'SYSTEM', \`$null, 5\)"
        $script:text | Should -Match 'Principal\.LogonType = 5'
        $script:text | Should -Match "StartBoundary = \(Get-Date\)\.AddMinutes\(2\)\.ToString\('s'\)"
        $script:text | Should -Match 'StartWhenAvailable = \$true'
        $script:text | Should -Not -Match 'New-ScheduledTask|Register-ScheduledTask'
        $script:text | Should -Match 'uninstall started:'
    }
    It 'refuses an agent too old to take -yes (its usage: exit code 2)' {
        $script:text | Should -Match "\`$ErrorActionPreference = 'Continue'\r?\n& \`$exe isolation status -yes \*> \`$null\r?\n\`$probe = \`$LASTEXITCODE"
        $script:text | Should -Match 'probe -eq 2\) \{ Write-Output ''The agent on this computer is too old'
    }
}
