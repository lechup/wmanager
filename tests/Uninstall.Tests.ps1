# Tests for the library's uninstall single job (library\once\uninstall.ps1, v1.3, 26c): the command line its task
# runs (its function read from the script, the rest of it registers the task); and the agent's removal of the
# payload's tasks and VPN tunnels (agent\internal\winagent\remove.ps1, built into the agent).
# To run (Pester 5): Invoke-Pester .\tests\Uninstall.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    $file = Join-Path $root 'library\once\uninstall.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
    foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
        . ([scriptblock]::Create($f.Extent.Text))
    }
    $script:text = Get-Content -LiteralPath $file -Raw
    . (Join-Path $root 'agent\internal\winagent\remove.ps1')

    # The Task Scheduler's COM, as remove.ps1 uses it: the root folder (\) with \wmanager in it (or not), its tasks
    # (Name, State: 4 running), each call noted in Log
    function New-FakeScheduler {
        param([object[]]$Tasks = @(), [switch]$NoFolder)
        $log = New-Object 'System.Collections.Generic.List[string]'
        $list = @(foreach ($t in $Tasks) {
            $o = [pscustomobject]@{ Name = $t.Name; State = $t.State; Log = $log }
            $o | Add-Member -MemberType ScriptMethod -Name Stop -Value { param($f) $this.Log.Add("stop $($this.Name)") }
            $o
        })
        $wm = [pscustomobject]@{ Name = 'wmanager'; Tasks = $list; Log = $log }
        $wm | Add-Member -MemberType ScriptMethod -Name GetTasks -Value { param($f) $this.Tasks }
        $wm | Add-Member -MemberType ScriptMethod -Name DeleteTask -Value { param($n, $f) $this.Log.Add("delete $n") }
        $folders = @([pscustomobject]@{ Name = 'Microsoft' })
        if (-not $NoFolder) { $folders += $wm }
        $top = [pscustomobject]@{ Folders = $folders; Log = $log }
        $top | Add-Member -MemberType ScriptMethod -Name GetFolders -Value { param($f) $this.Folders }
        $top | Add-Member -MemberType ScriptMethod -Name DeleteFolder -Value { param($n, $f) $this.Log.Add("delete folder $n") }
        $svc = [pscustomobject]@{ Top = $top; Wm = $wm; There = -not $NoFolder; Log = $log }
        $svc | Add-Member -MemberType ScriptMethod -Name GetFolder -Value {
            param($p)
            if ($p -eq '\') { return $this.Top }
            if ($p -eq '\wmanager' -and $this.There) { return $this.Wm }
            throw "no folder $p"
        }
        $svc
    }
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
        foreach ($bad in @('a b', 'a\b', 'a"b', 'a&b', '', "a`n")) {
            { Get-UninstallCommand -Exe 'C:\x.exe' -Schtasks 'C:\y.exe' -Task $bad } | Should -Throw
        }
    }
}

Describe 'The script' {
    It 'registers its task through COM (the module is slow as SYSTEM) as SYSTEM, at the root, new and only SYSTEM''s and the administrators'', two minutes on, run when the computer is next on, and says it started' {
        $script:text | Should -Match "New-Object -ComObject Schedule.Service"
        $script:text | Should -Match "if \(@\(\`$top\.GetTasks\(1\) \| Where-Object \{ \`$_\.Name -eq \`$task \}\)\.Count\) \{ \`$top\.DeleteTask\(\`$task, 0\) \}"
        $script:text | Should -Match "\`$top\.RegisterTaskDefinition\(\`$task, \`$def, 2, 'SYSTEM', \`$null, 5, 'D:P\(A;;FA;;;SY\)\(A;;FA;;;BA\)'\)"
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

Describe 'Remove-WmPayloadTasks' {
    It 'stops a task that runs, deletes each, then their folder' {
        $s = New-FakeScheduler -Tasks @(@{ Name = 'wmanager-Logon'; State = 3 }, @{ Name = 'wmanager-Update'; State = 4 })
        Remove-WmPayloadTasks -Service $s
        ($s.Log -join '|') | Should -BeExactly 'delete wmanager-Logon|stop wmanager-Update|delete wmanager-Update|delete folder wmanager'
    }
    It 'does nothing without the folder (no error: a computer without the payload''s tasks, a second uninstall)' {
        $s = New-FakeScheduler -NoFolder
        { Remove-WmPayloadTasks -Service $s } | Should -Not -Throw
        $s.Log.Count | Should -Be 0
    }
}

Describe 'Remove-WmPayloadTunnels' {
    BeforeEach {
        $script:wm = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path (Join-Path $script:wm 'lib') | Out-Null
        $global:WmTestLog = New-Object 'System.Collections.Generic.List[string]'
        $global:WmTestProfiles = @()
        # The profiles' records and their removal, as lib\Profiles.ps1 has them, each call noted
        Set-Content -LiteralPath (Join-Path $script:wm 'lib\Profiles.ps1') -Value @'
function Get-WmProfiles { $global:WmTestProfiles }
function Remove-WmProfile { param($Kind, $Name) if ($Name -eq 'Broken') { throw 'in use' }; $global:WmTestLog.Add("remove $Kind $Name") }
function Unregister-WmProfile { param($Kind, $Name, $Source) $global:WmTestLog.Add("unregister $Kind $Name $Source") }
'@
        Mock Get-WmTunnelServices { @() }
        Mock Start-Process { $global:WmTestLog.Add("wireguard $($ArgumentList -join ' ')") }
        Mock Get-Service { $null }
    }
    AfterEach { Remove-Variable -Name WmTestLog, WmTestProfiles, WmTestRoot -Scope Global -ErrorAction SilentlyContinue }

    It 'removes the WireGuard and OpenVPN profiles recorded, not the rest, and then a tunnel service still running a file of wmanager''s folder' {
        $global:WmTestProfiles = @(
            [pscustomobject]@{ Kind = 'wireguard'; Name = 'Office'; Source = 'a.ps1' },
            [pscustomobject]@{ Kind = 'wifi'; Name = 'Net'; Source = 'b.ps1' },
            [pscustomobject]@{ Kind = 'openvpn'; Name = 'Home'; Source = 'c.ps1' })
        $global:WmTestRoot = $script:wm
        Mock Get-WmTunnelServices {
            [pscustomobject]@{ Name = 'Left'; Image = "`"C:\Program Files\WireGuard\wireguard.exe`" /tunnelservice `"$global:WmTestRoot\state\wireguard\Left.conf`"" }
            [pscustomobject]@{ Name = 'Own'; Image = '"C:\Program Files\WireGuard\wireguard.exe" /tunnelservice "C:\Program Files\WireGuard\Data\Configurations\Own.conf.dpapi"' }
        }
        { Remove-WmPayloadTunnels -Root $script:wm } | Should -Not -Throw
        ($global:WmTestLog -join '|') | Should -BeExactly 'remove wireguard Office|unregister wireguard Office a.ps1|remove openvpn Home|unregister openvpn Home c.ps1|wireguard /uninstalltunnelservice Left'
    }
    It 'tries every one, and then says which stayed' {
        $global:WmTestProfiles = @(
            [pscustomobject]@{ Kind = 'wireguard'; Name = 'Broken'; Source = 'a.ps1' },
            [pscustomobject]@{ Kind = 'openvpn'; Name = 'Home'; Source = 'c.ps1' })
        { Remove-WmPayloadTunnels -Root $script:wm } | Should -Throw '*wireguard Broken: in use*'
        ($global:WmTestLog -join '|') | Should -BeExactly 'remove openvpn Home|unregister openvpn Home c.ps1'
    }
    It 'does nothing without the payload''s scripts nor tunnels' {
        Remove-Item -LiteralPath (Join-Path $script:wm 'lib\Profiles.ps1')
        { Remove-WmPayloadTunnels -Root $script:wm } | Should -Not -Throw
        $global:WmTestLog.Count | Should -Be 0
    }
}
