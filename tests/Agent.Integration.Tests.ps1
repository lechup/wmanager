# Integration tests of the payload with wmanager-agent on real Windows (decided 2026-12-01, stage 7b): the agent is a
# fake (tests/ci/fakeagent: its `verify` prints the view this test writes, C:\wm-ci\view.json), the payload's copy is
# written here as the agent writes it (state\managed, its files under files\), and the payload's real code runs:
# group scripts, secrets, jobs, the Loki batch, the scheduled tasks, Invoke-Jobs.ps1 and Invoke-Startup.ps1. They
# CHANGE the computer (C:\Program Files\wmanager, C:\ProgramData\wmanager, C:\wm-ci, scheduled tasks), so they run
# only when WM_CI_AGENT names the fake agent's program: on a throwaway CI runner (.github/workflows/tests.yml).
#   tests\ci\Invoke-Tests.ps1 -Kind Integration -Path tests\Agent.Integration.Tests.ps1

Describe 'The payload with wmanager-agent on Windows' -Tag 'Integration' -Skip:(-not $env:WM_CI_AGENT) {
    BeforeAll {
        $root = Split-Path $PSScriptRoot -Parent
        . (Join-Path $root 'lib\Common.ps1')
        . (Join-Path $root 'lib\Choco.ps1')
        . (Join-Path $root 'lib\Managed.ps1')
        . (Join-Path $root 'lib\Task.ps1')
        Initialize-WmLanguage -Lang 'en'

        $marker = 'C:\wm-ci\marker.txt'
        $failMarker = 'C:\wm-ci\fail.txt'
        $secretFile = 'C:\wm-ci\secret.txt'
        $secretValue = 'ci-Secret-4711'

        # What a run before left (the source's tests, another run): gone
        foreach ($p in @('C:\wm-ci', $script:WmManagedDir, $script:WmScriptsState, $script:WmScriptsFailed, $script:WmJobsState)) {
            if ($p -and (Test-Path -LiteralPath $p)) { Remove-Item -LiteralPath $p -Recurse -Force }
        }
        New-Item -ItemType Directory -Force -Path 'C:\wm-ci' | Out-Null
        # The agent: its program where the payload looks for it
        New-Item -ItemType Directory -Force -Path (Split-Path $script:WmAgentExe -Parent) | Out-Null
        Copy-Item -LiteralPath $env:WM_CI_AGENT -Destination $script:WmAgentExe -Force
        $script:WmAgentMode = $null
        Initialize-WmRoot
        # The agent's folder, as the agent makes it (SYSTEM's and the administrators' only): the runs' lock is a file
        # in it (Enter-WmLock), and Invoke-Jobs.ps1 runs only with it
        $agentDir = Join-Path $script:WmStateDir 'agent'
        if (-not (Test-WmAgentFolder $agentDir)) {
            if (Test-Path -LiteralPath $agentDir) { Remove-Item -LiteralPath $agentDir -Recurse -Force }
            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
            [IO.Directory]::CreateDirectory($agentDir, $acl) | Out-Null
        }
        Initialize-WmLog 'ci'

        # The state's files: the common list, group all (the daily system report) and CI's group ci
        $script:sources = @{}
        $fixtures = Join-Path $root 'tests\fixtures\management'
        $script:sources['choco-reqs.txt'] = Join-Path $fixtures 'choco-reqs.txt'
        foreach ($base in @(@{ Dir = (Join-Path $fixtures 'groups\all'); Prefix = 'groups/all/' }, @{ Dir = (Join-Path $fixtures 'groups\ci'); Prefix = 'groups/ci/' })) {
            foreach ($f in @(Get-ChildItem -LiteralPath $base.Dir -Recurse -File)) {
                $script:sources[$base.Prefix + $f.FullName.Substring($base.Dir.Length + 1).Replace('\', '/')] = $f.FullName
            }
        }

        # The agent's copy and its view, as the agent writes them: a state of the serial given, the files changed as
        # given (path -> content), the secrets given
        function Publish-View {
            param([long]$Serial, [hashtable]$Changed = @{}, [hashtable]$Secrets = @{ CiShare = $secretValue; Unused = 'not-for-this-script' })
            $files = Join-Path $script:WmManagedDir 'files'
            if (Test-Path -LiteralPath $script:WmManagedDir) { Remove-Item -LiteralPath $script:WmManagedDir -Recurse -Force }
            New-Item -ItemType Directory -Force -Path $files | Out-Null
            $hashes = @{}
            foreach ($path in $script:sources.Keys) {
                $dst = Join-Path $files ($path -replace '/', '\')
                New-Item -ItemType Directory -Force -Path (Split-Path $dst -Parent) | Out-Null
                if ($Changed.ContainsKey($path)) { [IO.File]::WriteAllText($dst, $Changed[$path], (New-Object Text.UTF8Encoding $true)) }
                else { Copy-Item -LiteralPath $script:sources[$path] -Destination $dst }
                $hashes[$path] = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant()
            }
            [IO.File]::WriteAllText((Join-Path $script:WmManagedDir 'state.json'), '{}')
            $view = [ordered]@{ hash = ('c' * 64); admins = 1; serial = $Serial; computer = ('d' * 64); name = $env:COMPUTERNAME
                listed = $true; groups = @('all', 'ci'); files = $hashes; version = @{ name = 'v1.0.0'; files = @{} }
                settings = [ordered]@{ update_days = @('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'); update_time = '12:00'
                    chocolatey_install_url = 'https://community.chocolatey.org/install.ps1'
                    chocolatey_sources = @(@{ name = 'chocolatey'; url = 'https://community.chocolatey.org/api/v2/'; priority = 0; enabled = $true; user = ''; password_secret = '' })
                    skip_running_packages = $true; running_process_map = @{}; rerun_debloat = $false
                    debloat = @{ remove_apps = $false; onedrive = $false; policies = $false; edge = $false }; privacy = $false; remove_appx = @()
                    default_browser = @{ package = ''; name = ''; prog_id = '' }; admin_account = ''; log_retention_days = 30
                    script_timeout_minutes = 5; job_timeout_minutes = 5; rustdesk_server = '' }
                secrets = $Secrets }
            [IO.File]::WriteAllText('C:\wm-ci\view.json', ($view | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding $false))
        }
        # A new run of wmanager: the view and the content read again
        function Reset-WmRun {
            $script:WmManaged = $null; $script:WmManagedError = $null
            $script:WmAgentView = $null; $script:WmAgentViewError = $null
        }
        function Clear-WmBuffer { $script:WmLogBuffer.Clear() }
        function Get-WmBuffer { $script:WmLogBuffer.ToArray() }
        Publish-View -Serial 1
    }
    AfterAll {
        Remove-Item -LiteralPath $script:WmAgentExe -Force -ErrorAction SilentlyContinue
        $script:WmAgentMode = $null
    }

    It 'runs the content of the agent''s view: its groups, the lists merged, the scripts and jobs' {
        Reset-WmRun
        $c = Get-WmManagedContent -Config @{}
        $c.Serial | Should -Be 1
        $c.Groups | Should -Be @('all', 'ci')
        ($c.Requirements | Where-Object Name -eq '7zip').Pinned | Should -BeTrue      # the ci entry replaces the common one
        @($c.Scripts | ForEach-Object Path) | Should -Be @('groups/ci/scripts/10-marker.ps1', 'groups/ci/scripts/20-fail.ps1', 'groups/ci/scripts/30-secret.ps1', 'groups/ci/scripts/40-user.ps1')
        @($c.Jobs | ForEach-Object Name) | Should -Contain 'ci/ping'
    }

    It 'runs a script once per content, and a failing one every time' {
        Reset-WmRun
        Invoke-WmGroupScripts -Config @{}
        Reset-WmRun
        Invoke-WmGroupScripts -Config @{}
        @(Get-Content -LiteralPath $marker).Count | Should -Be 1
        @(Get-Content -LiteralPath $failMarker).Count | Should -Be 2
    }

    It 'waits before trying a failed script again in the hourly run' {
        Reset-WmRun
        Invoke-WmGroupScripts -Config @{} -RetryFailedAfterHours 20
        @(Get-Content -LiteralPath $failMarker).Count | Should -Be 2
    }

    It 'gives a script the secret it names from the state, keeps the value out of the log, and without it runs nothing' {
        [IO.File]::ReadAllText($secretFile) | Should -BeExactly $secretValue
        $lines = @(Get-WmBuffer | ForEach-Object Line) -join "`n"
        $lines | Should -Match 'secret: \*\*\*'
        $lines | Should -Match 'on stderr too: \*\*\*'
        $lines | Should -Not -Match $secretValue
        [IO.File]::ReadAllText($script:WmLogFile) | Should -Not -Match $secretValue

        # A state without it (another serial: the script runs again): it doesn't run, and an error says why
        Remove-Item -LiteralPath $secretFile
        Publish-View -Serial 2 -Secrets @{ Unused = 'not-for-this-script' } -Changed @{ 'groups/ci/scripts/30-secret.ps1' = ([IO.File]::ReadAllText($script:sources['groups/ci/scripts/30-secret.ps1']) + "`r`n# v2`r`n") }
        try {
            Reset-WmRun
            Clear-WmBuffer
            Invoke-WmGroupScripts -Config @{} -RetryFailedAfterHours 20
            Test-Path -LiteralPath $secretFile | Should -BeFalse
            $errors = @(Get-WmBuffer | Where-Object { $_.Level -eq 'error' } | ForEach-Object Line) -join "`n"
            $errors | Should -Match 'groups/ci/scripts/30-secret\.ps1: .*CiShare'
        } finally {
            Publish-View -Serial 1
            Clear-WmBuffer
        }
    }

    It 'runs the due jobs and puts their lines in the agent''s outbox, with a task label' {
        Reset-WmRun
        Clear-WmBuffer
        $c = Get-WmManagedContent -Config @{} -CachedOnly
        Invoke-WmGroupJobs -Config @{} -Content $c
        $ping = @(Get-WmBuffer | Where-Object { $_.Task -eq 'ci/ping' -and $_.Line.StartsWith('{') })
        $ping.Count | Should -Be 1
        $p = $ping[0].Line | ConvertFrom-Json
        $p.group | Should -Be 'ci'
        $p.job | Should -Be 'ci/ping'

        Send-WmLokiLog -Config @{}
        $batch = Get-ChildItem -LiteralPath (Join-Path $script:WmLogDir 'outbox') -Filter '*.json' -File | Sort-Object Name | Select-Object -Last 1
        $json = Get-Content -LiteralPath $batch.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $stream = @($json.streams | Where-Object { $_.stream.task -eq 'ci/ping' -and $_.stream.level -eq 'info' })
        $stream.Count | Should -Be 1
        @($stream[0].values | Where-Object { $_[1].StartsWith('{') }).Count | Should -Be 1
    }

    It 'does not run a job again before its time' {
        Reset-WmRun
        Clear-WmBuffer
        Invoke-WmGroupJobs -Config @{} -Content (Get-WmManagedContent -Config @{} -CachedOnly)
        @(Get-WmBuffer | Where-Object { $_.Task -eq 'ci/ping' }).Count | Should -Be 0
    }

    It 'runs a changed script again (a newer state)' {
        Publish-View -Serial 3 -Changed @{ 'groups/ci/scripts/10-marker.ps1' = ([IO.File]::ReadAllText($script:sources['groups/ci/scripts/10-marker.ps1']) + "`r`n# v3`r`n") }
        Reset-WmRun
        Invoke-WmGroupScripts -Config @{}
        @(Get-Content -LiteralPath $marker).Count | Should -Be 2
    }

    It 'runs Invoke-Jobs.ps1 from start to end' {
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'Invoke-Jobs.ps1')
        $LASTEXITCODE | Should -Be 0
        Test-Path -LiteralPath (Join-Path $script:WmLogDir ('jobs-{0}.log' -f (Get-Date -Format 'yyyy-MM-dd'))) | Should -BeTrue
    }

    It 'runs a script that says run-as user in the session of the signed-in person, from SYSTEM (when the runner has one)' {
        # Run as an administrator above, it found nobody: it waits for the run of SYSTEM
        (Read-WmTabState $script:WmScriptsState).Keys | Where-Object { $_ -like 'groups/ci/scripts/40-user.ps1*' } | Should -BeNullOrEmpty
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$(Join-Path $root 'Invoke-Jobs.ps1')`""
        $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName 'wm-ci-jobs-system' -Action $action -Principal $principal -Force | Out-Null
        try {
            Start-ScheduledTask -TaskName 'wm-ci-jobs-system'
            $deadline = (Get-Date).AddMinutes(4)
            do { Start-Sleep -Seconds 3 } while ((Get-Date) -lt $deadline -and (Get-ScheduledTask -TaskName 'wm-ci-jobs-system').State -eq 'Running')
            Write-Host "Invoke-Jobs.ps1 as SYSTEM: $((Get-ScheduledTaskInfo -TaskName 'wm-ci-jobs-system').LastTaskResult)"
        } finally {
            Unregister-ScheduledTask -TaskName 'wm-ci-jobs-system' -Confirm:$false
        }
        $all = @(Get-Content -LiteralPath (Join-Path $script:WmLogDir ('jobs-{0}.log' -f (Get-Date -Format 'yyyy-MM-dd'))))
        $log = $all | Where-Object { $_ -like '*40-user*' -or $_ -like '*ran as*' }
        $log | ForEach-Object { Write-Host $_ }
        # The signed-in users read (a run without anyone signed in too): else every run-as user script would wait
        ($all -join "`n") | Should -Not -Match ([regex]::Escape((Get-WmText 'managed.sessions_failed' @('')).TrimEnd()))
        $sessions = @(Get-ChildItem -LiteralPath 'C:\wm-ci' -Filter 'user-*.txt' -ErrorAction SilentlyContinue)
        if ($sessions.Count -eq 0 -and -not ($log -match '40-user')) { Set-ItResult -Skipped -Because 'nobody is signed in on this runner'; return }
        $text = Get-Content -LiteralPath $sessions[0].FullName
        Write-Host $text
        $text | Should -Not -Match 'nt authority'
        $text | Should -Match '\|ci\|False$'
        ($log -join "`n") | Should -Match 'groups/ci/scripts/40-user\.ps1 \(.+\): done'
        @((Read-WmTabState $script:WmScriptsState).Keys | Where-Object { $_ -like 'groups/ci/scripts/40-user.ps1|S-1-5-*' }).Count | Should -Be 1
    }

    It 'registers the hourly jobs task, the sign-in task and the startup task' {
        Reset-WmRun
        Register-WmTasks -Config @{}
        $jobs = Get-ScheduledTask -TaskPath $script:WmTaskPath -TaskName $script:WmTaskJobs
        ($jobs.Triggers | Select-Object -First 1).Repetition.Interval | Should -Be 'PT1H'
        $jobs.Actions[0].Arguments | Should -BeLike '*Invoke-Jobs.ps1*'
        $logon = Get-ScheduledTask -TaskPath $script:WmTaskPath -TaskName $script:WmTaskLogon
        ($logon.Triggers | Select-Object -First 1).CimClass.CimClassName | Should -Be 'MSFT_TaskLogonTrigger'
        $logon.Principal.UserId | Should -Be 'SYSTEM'
        $startup = Get-ScheduledTask -TaskPath $script:WmTaskPath -TaskName $script:WmTaskStartup
        (@($startup.Triggers)[0]).CimClass.CimClassName | Should -Be 'MSFT_TaskBootTrigger'
        $startup.Actions[0].Arguments | Should -BeLike '*Invoke-Startup.ps1*'
    }

    It 'runs Invoke-Startup.ps1 from start to end: the group''s startup script with its secret, hidden in the log' {
        $startupMarker = 'C:\wm-ci\startup.txt'
        Remove-Item -LiteralPath $startupMarker -ErrorAction SilentlyContinue
        # Once a start: what ran at this one before (the source's tests on this runner) not counted
        Remove-Item -LiteralPath $script:WmStartupServed -ErrorAction SilentlyContinue
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'Invoke-Startup.ps1')
        $LASTEXITCODE | Should -Be 0
        [IO.File]::ReadAllText($startupMarker) | Should -BeExactly ('ci|{0}|{1}' -f $env:COMPUTERNAME, $secretValue)
        $log = Get-ChildItem -LiteralPath $script:WmLogDir -Filter 'startup-*.log' | Sort-Object LastWriteTime | Select-Object -Last 1
        $text = [IO.File]::ReadAllText($log.FullName)
        $text | Should -Match 'startup secret: \*\*\*'
        $text | Should -Not -Match $secretValue
    }
    It 'compiles the session launcher in Windows PowerShell 5.1, and runs Invoke-Logon.ps1 from start to end' {
        . (Join-Path $root 'lib\UserSession.ps1')
        # Not SYSTEM here: no user token, so no sessions, and nothing to run
        { $null = Get-WmUserSessions } | Should -Not -Throw
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'Invoke-Logon.ps1')
        $LASTEXITCODE | Should -Be 0
    }

    It 'registers a task for each event an event script names, and changes or removes them as the state does' {
        $list = @(Get-WmEventTaskList -Content (Get-WmManagedContent -Config @{} -CachedOnly))
        $list.Count | Should -Be 1
        $list[0].Script | Should -Be 'ci/on-test'
        $lockSpec = (Get-WmEventSpecs '# wmanager-event: lock').Events[0]
        $wanted = @($list[0], [pscustomobject]@{ Script = 'ci/on-test'; Index = 2; Key = (Get-WmEventKey 'lock'); Spec = $lockSpec
                                                 Description = 'wmanager: event script ci/on-test, at "lock" (v1)' })
        Sync-WmEventTasks -Wanted $wanted
        $byEvent = Get-ScheduledTask -TaskPath $script:WmTaskPath -TaskName 'wmanager-Event-ci+on-test-1'
        $trigger = $byEvent.Triggers | Select-Object -First 1
        $trigger.CimClass.CimClassName | Should -Be 'MSFT_TaskEventTrigger'
        $trigger.Subscription | Should -Match 'Path="Application"'
        $trigger.Subscription | Should -Match ([regex]::Escape("Provider[@Name='wmanager-ci'] and EventID=4242"))
        @($trigger.ValueQueries | ForEach-Object { "$($_.Name)=$($_.Value)" } | Sort-Object) |
            Should -Be @('Log=Event/System/Channel', 'Record=Event/System/EventRecordID')
        $byEvent.Actions[0].Arguments | Should -BeLike ('*Invoke-Event.ps1" -Script "ci/on-test" -Key {0} -Record "$(Record)" -Log "$(Log)"' -f (Get-WmEventKey 'Application 4242 wmanager-ci'))
        $byEvent.Principal.UserId | Should -Be 'SYSTEM'
        $byEvent.Settings.MultipleInstances | Should -Be 'IgnoreNew'
        $byLock = Get-ScheduledTask -TaskPath $script:WmTaskPath -TaskName 'wmanager-Event-ci+on-test-2'
        $trigger = $byLock.Triggers | Select-Object -First 1
        $trigger.CimClass.CimClassName | Should -Be 'MSFT_TaskSessionStateChangeTrigger'
        [int]$trigger.StateChange | Should -Be 7
        [string]$trigger.UserId | Should -BeNullOrEmpty
        $byLock.Actions[0].Arguments | Should -BeLike ('*Invoke-Event.ps1" -Script "ci/on-test" -Key {0} -Session' -f (Get-WmEventKey 'lock'))
        # The same again changes nothing; one event less removes its task
        Mock Register-ScheduledTask { }
        Sync-WmEventTasks -Wanted $wanted
        Should -Invoke Register-ScheduledTask -Times 0
        Sync-WmEventTasks -Wanted @($list[0])
        Get-ScheduledTask -TaskPath $script:WmTaskPath -TaskName 'wmanager-Event-ci+on-test-2' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Get-ScheduledTask -TaskPath $script:WmTaskPath -TaskName 'wmanager-Event-ci+on-test-1' | Should -Not -BeNullOrEmpty
    }

    It 'runs the event script from its task at its event, as SYSTEM: the event''s log and record, the secret hidden in the log' {
        # The task runs the installed copy
        . (Join-Path $root 'lib\SelfUpdate.ps1')
        Copy-WmProgramFiles -From $root -To $script:WmRoot
        $file = 'C:\wm-ci\event.txt'
        Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
        $task = 'wmanager-Event-ci+on-test-1'
        Reset-WmRun
        try {
            Sync-WmEventTasks -Wanted (Get-WmEventTaskList -Content (Get-WmManagedContent -Config @{} -CachedOnly))
            if (-not [Diagnostics.EventLog]::SourceExists('wmanager-ci')) { New-EventLog -LogName Application -Source 'wmanager-ci' }
            Write-EventLog -LogName Application -Source 'wmanager-ci' -EventId 4242 -EntryType Information -Message 'wmanager CI: an event for an event script'
            $record = (Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'wmanager-ci'; Id = 4242 } -MaxEvents 1).RecordId
            for ($i = 0; $i -lt 60 -and -not (Test-Path -LiteralPath $file); $i++) { Start-Sleep -Seconds 2 }
            for ($i = 0; $i -lt 30 -and (Get-ScheduledTask -TaskPath $script:WmTaskPath -TaskName $task).State -eq 'Running'; $i++) { Start-Sleep -Seconds 2 }
            $info = Get-ScheduledTaskInfo -TaskPath $script:WmTaskPath -TaskName $task
            Write-Host "Task: last run $($info.LastRunTime), result $($info.LastTaskResult)"
            @(Get-Content -LiteralPath $file) | Should -Be @("ci|Application 4242 wmanager-ci|Application|$record|$secretValue")
            $info.LastTaskResult | Should -Be 0
            $log = Get-ChildItem -LiteralPath $script:WmLogDir -Filter 'events-*.log' | Sort-Object LastWriteTime | Select-Object -Last 1
            $text = [IO.File]::ReadAllText($log.FullName)
            $text | Should -Match 'ci/on-test \(Application 4242 wmanager-ci\): starting'
            $text | Should -Match 'event secret: \*\*\*'
            $text | Should -Match 'ci/on-test: done'
            $text | Should -Not -Match ([regex]::Escape($secretValue))
        } finally {
            Sync-WmEventTasks -Wanted @()
        }
    }

    It 'runs a program from SYSTEM in the session of the signed-in user, with variables, output and exit code' {
        $dir = 'C:\wm-ci\logon'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $result = Join-Path $dir 'result.txt'
        Remove-Item -LiteralPath $result -ErrorAction SilentlyContinue
        Set-Content -LiteralPath (Join-Path $dir 'user.ps1') -Value @(
            '"user: $(whoami)"'
            '"folder: $((Get-Location).Path)"'
            '"variable: $env:WMANAGER_SECRET_CI"'
            '"stdin: [$([Console]::In.ReadLine())]"'
            '[Console]::Error.WriteLine("on stderr")'
            'exit 7')
        Set-Content -LiteralPath (Join-Path $dir 'probe.ps1') -Value @(
            ". '$(Join-Path $root 'lib\Common.ps1')'"
            ". '$(Join-Path $root 'lib\UserSession.ps1')'"
            "Initialize-WmLanguage -Lang 'en'"
            "`$out = '$result'"
            '$s = @(Get-WmUserSessions)'
            '"sessions: $($s.Count)" | Set-Content $out'
            'foreach ($x in $s) { "session $($x.SessionId) $($x.Domain)\$($x.User) $($x.LogonId)" | Add-Content $out }'
            'if ($s.Count -gt 0) {'
            '    try {'
            "        `$r = Invoke-WmUserScript -SessionId `$s[0].SessionId -File '$(Join-Path $dir 'user.ps1')' -Environment @{ WMANAGER_SECRET_CI = 'ci-logon-4711' } -TimeoutMinutes 2"
            '        "exit: $($r.ExitCode)" | Add-Content $out'
            '        "output: $($r.Output.Trim() -replace ''\s*\r?\n\s*'', '' | '')" | Add-Content $out'
            '        "errors: $($r.Errors.Trim())" | Add-Content $out'
            '    } catch { "failed: $_" | Add-Content $out }'
            '}'
            '"end" | Add-Content $out')
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$(Join-Path $dir 'probe.ps1')`""
        $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName 'wm-ci-logon-probe' -Action $action -Principal $principal -Force | Out-Null
        try {
            Start-ScheduledTask -TaskName 'wm-ci-logon-probe'
            $deadline = (Get-Date).AddMinutes(3)
            while ((Get-Date) -lt $deadline -and -not ((Test-Path -LiteralPath $result) -and (Get-Content -LiteralPath $result) -contains 'end')) { Start-Sleep -Seconds 2 }
        } finally {
            Unregister-ScheduledTask -TaskName 'wm-ci-logon-probe' -Confirm:$false
        }
        $text = (Get-Content -LiteralPath $result) -join "`n"
        Write-Host $text
        $text | Should -Match '(?m)^end$'
        if ($text -match 'sessions: 0') { Set-ItResult -Skipped -Because 'nobody is signed in on this runner (the VM test covers it)'; return }
        $text | Should -Match 'exit: 7'
        $text | Should -Match 'variable: ci-logon-4711'
        $text | Should -Match 'errors: on stderr'
        # Its input is empty: what reads it gets nothing at once instead of waiting
        $text | Should -Match 'stdin: \[\]'
        $text | Should -Not -Match 'user: nt authority'
        # Its working folder wmanager's own for that person (state\user-work\<SID>), not the folder their TEMP names
        $text | Should -Match ('folder: ' + [regex]::Escape((Join-Path $script:WmStateDir 'user-work')) + '\\S-1-5-[0-9-]+ ')
    }

    It 'gives the process in the user''s session only its own handles, and its output when it leaves a program running' {
        $dir = 'C:\wm-ci\logon'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $result = Join-Path $dir 'result-left.txt'
        $held = Join-Path $dir 'held.txt'
        Remove-Item -LiteralPath $result, $held -ErrorAction SilentlyContinue
        # The user's script starts a program that stays (without a window of its own: it gets the script's handles)
        Set-Content -LiteralPath (Join-Path $dir 'left.ps1') -Value @(
            "'before'"
            '$p = Start-Process -FilePath (Join-Path $env:SystemRoot ''System32\WindowsPowerShell\v1.0\powershell.exe'') -ArgumentList ''-NoProfile'', ''-Command'', ''Start-Sleep -Seconds 40'' -NoNewWindow -PassThru'
            '"pid: $($p.Id)"'
            "'after'"
            'exit 5')
        # SYSTEM holds a file open with an inheritable handle (as one a module opened could be) while it runs the script;
        # after that, a copy the program left running had inherited would keep the file from being opened alone
        Set-Content -LiteralPath (Join-Path $dir 'probe-left.ps1') -Value @(
            ". '$(Join-Path $root 'lib\Common.ps1')'"
            ". '$(Join-Path $root 'lib\UserSession.ps1')'"
            "Initialize-WmLanguage -Lang 'en'"
            "`$out = '$result'"
            "`$held = '$held'"
            '$s = @(Get-WmUserSessions)'
            '"sessions: $($s.Count)" | Set-Content $out'
            'if ($s.Count -gt 0) {'
            '    $fs = New-Object IO.FileStream($held, ''Create'', ''ReadWrite'', ([IO.FileShare]''Read, Inheritable''))'
            '    $watch = [Diagnostics.Stopwatch]::StartNew()'
            '    try {'
            "        `$r = Invoke-WmUserScript -SessionId `$s[0].SessionId -File '$(Join-Path $dir 'left.ps1')' -TimeoutMinutes 2"
            '        "exit: $($r.ExitCode)" | Add-Content $out'
            '        "seconds: $([int]$watch.Elapsed.TotalSeconds)" | Add-Content $out'
            '        "output: $($r.Output.Trim() -replace ''\s*\r?\n\s*'', '' | '')" | Add-Content $out'
            '    } catch { "failed: $_" | Add-Content $out } finally { $fs.Dispose() }'
            '    try { [IO.File]::Open($held, ''Open'', ''ReadWrite'', ''None'').Dispose(); ''held: no'' | Add-Content $out }'
            '    catch { "held: yes ($($_.Exception.Message))" | Add-Content $out }'
            '    if ($r -and $r.Output -match ''pid: (\d+)'') { Stop-Process -Id ([int]$Matches[1]) -Force -ErrorAction SilentlyContinue }'
            '}'
            '"end" | Add-Content $out')
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$(Join-Path $dir 'probe-left.ps1')`""
        $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName 'wm-ci-left-probe' -Action $action -Principal $principal -Force | Out-Null
        try {
            Start-ScheduledTask -TaskName 'wm-ci-left-probe'
            $deadline = (Get-Date).AddMinutes(3)
            while ((Get-Date) -lt $deadline -and -not ((Test-Path -LiteralPath $result) -and (Get-Content -LiteralPath $result) -contains 'end')) { Start-Sleep -Seconds 2 }
        } finally {
            Unregister-ScheduledTask -TaskName 'wm-ci-left-probe' -Confirm:$false
        }
        $text = (Get-Content -LiteralPath $result) -join "`n"
        Write-Host $text
        $text | Should -Match '(?m)^end$'
        if ($text -match 'sessions: 0') { Set-ItResult -Skipped -Because 'nobody is signed in on this runner (the VM test covers it)'; return }
        $text | Should -Match 'exit: 5'
        # All it wrote, without waiting for the program it left running
        $text | Should -Match 'output: before \| pid: \d+ \| after'
        [int]([regex]::Match($text, 'seconds: (\d+)').Groups[1].Value) | Should -BeLessThan 15
        # Only the three handles it was given: none of SYSTEM's others
        $text | Should -Match 'held: no'
    }
}
