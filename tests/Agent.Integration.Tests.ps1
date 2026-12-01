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
        Initialize-WmLog 'ci'

        # The state's files: the example's common list and group all, CI's group ci
        $script:sources = @{}
        $examples = Join-Path $root 'examples\management'
        $fixtures = Join-Path $root 'tests\fixtures\management'
        $script:sources['choco-reqs.txt'] = Join-Path $examples 'choco-reqs.txt'
        foreach ($base in @(@{ Dir = (Join-Path $examples 'groups\all'); Prefix = 'groups/all/' }, @{ Dir = (Join-Path $fixtures 'groups\ci'); Prefix = 'groups/ci/' })) {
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
        Remove-Item -LiteralPath (Join-Path $root 'provision.config.psd1') -Force -ErrorAction SilentlyContinue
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
        # As provisioning leaves it (7b-2b drops the file): a configuration with nothing of its own
        Set-Content -LiteralPath (Join-Path $root 'provision.config.psd1') -Value '@{ }' -Encoding UTF8
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'Invoke-Jobs.ps1')
        $LASTEXITCODE | Should -Be 0
        Test-Path -LiteralPath (Join-Path $script:WmLogDir ('jobs-{0}.log' -f (Get-Date -Format 'yyyy-MM-dd'))) | Should -BeTrue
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
        Set-Content -LiteralPath (Join-Path $root 'provision.config.psd1') -Value '@{ }' -Encoding UTF8
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'Invoke-Startup.ps1')
        $LASTEXITCODE | Should -Be 0
        [IO.File]::ReadAllText($startupMarker) | Should -BeExactly ('ci|{0}|{1}' -f $env:COMPUTERNAME, $secretValue)
        $log = Get-ChildItem -LiteralPath $script:WmLogDir -Filter 'startup-*.log' | Sort-Object LastWriteTime | Select-Object -Last 1
        $text = [IO.File]::ReadAllText($log.FullName)
        $text | Should -Match 'startup secret: \*\*\*'
        $text | Should -Not -Match $secretValue
    }
}
