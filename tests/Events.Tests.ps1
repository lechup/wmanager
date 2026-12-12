# Tests for reading the security events (agent/internal/winagent/events.ps1, built into wmanager-agent; v1.2
# requirement 29), against event logs kept in memory: Windows' own is the VM test's. To run (Pester 5):
#   Invoke-Pester .\tests\Events.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'agent\internal\winagent\events.ps1')
    # An event as Get-WinEvent gives it: its id, record, time, provider, and XML with its data (EventData's named items,
    # or UserData's, as a log cleared has them)
    function script:Ev([int]$Id, [int64]$Record, [hashtable]$Data, [string]$Provider = 'Microsoft-Windows-Security-Auditing', [switch]$UserData) {
        $items = if ($UserData) {
            ($Data.GetEnumerator() | ForEach-Object { "<$($_.Key)>$([Security.SecurityElement]::Escape([string]$_.Value))</$($_.Key)>" }) -join ''
        } else {
            ($Data.GetEnumerator() | ForEach-Object { "<Data Name='$($_.Key)'>$([Security.SecurityElement]::Escape([string]$_.Value))</Data>" }) -join ''
        }
        $body = if ($UserData) { "<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>$items</LogFileCleared></UserData>" } else { "<EventData>$items</EventData>" }
        $xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>$Id</EventID></System>$body</Event>"
        $e = [pscustomobject]@{ Id = $Id; RecordId = $Record; TimeCreated = [datetime]'2026-12-07T10:00:00Z'; ProviderName = $Provider; Xml = $xml }
        $e | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
        $e
    }
}

Describe 'Read-WmSecurityEvents' {
    BeforeEach {
        # The logs: their records, oldest first
        $script:logs = @{
            'Security' = @(
                (Ev 4732 101 @{ TargetSid = 'S-1-5-32-544'; MemberSid = 'S-1-5-21-1-2-3-1001'; MemberName = '-'; SubjectDomainName = 'OFFICE-03'; SubjectUserName = 'tester' }),
                (Ev 4733 102 @{ TargetSid = 'S-1-5-32-555'; MemberSid = 'S-1-5-21-1-2-3-1001'; MemberName = '-'; SubjectDomainName = 'OFFICE-03'; SubjectUserName = 'tester' }),
                (Ev 4625 103 @{ TargetDomainName = 'OFFICE-03'; TargetUserName = 'Zaq12wsx!my-password'; LogonType = '2'; Status = '0xc000006d'; SubStatus = '0xc0000064'; IpAddress = '-'; ProcessName = 'C:\Windows\System32\svchost.exe' })
            )
            'System' = @(
                (Ev 7045 50 @{ ServiceName = 'Evil'; ImagePath = 'C:\evil.exe'; AccountName = 'LocalSystem' })
            )
            'Microsoft-Windows-Partition/Diagnostic' = @(
                (Ev 1006 7 @{ BusType = '7'; Manufacturer = 'Kingston'; Model = 'DataTraveler'; SerialNumber = '1234'; Capacity = '15502147584'; ParentId = 'USB\VID_0951&PID_1666\1234'; PartitionTable = 'AAEC' }),
                (Ev 1006 8 @{ BusType = '11'; Manufacturer = 'Samsung'; Model = 'SSD' })
            )
        }
        Mock Get-WmWinEvent {
            $all = @($script:logs[$Arguments.LogName] | Where-Object { $_ })
            if ($all.Count -eq 0) { return }   # an empty log, or one not there
            if ($Arguments.FilterXPath) {
                # As Windows filters: the ids the XPath names, after the record
                $after = [int64]([regex]::Match($Arguments.FilterXPath, 'EventRecordID > (\d+)').Groups[1].Value)
                $ids = @([regex]::Matches($Arguments.FilterXPath, 'EventID=(\d+)') | ForEach-Object { [int]$_.Groups[1].Value })
                return @($all | Where-Object { $_.RecordId -gt $after -and $_.Id -in $ids } | Select-Object -First $Arguments.MaxEvents)
            }
            if ($Arguments.Oldest) { return $all[0] }
            $all[-1]
        }
    }

    It 'sets the bookmarks at a first read, from now: no event' {
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{}) -Max 500
        @($r.events).Count | Should -Be 0
        $r.bookmarks['Security'] | Should -Be 103
        $r.bookmarks['System'] | Should -Be 50
        $r.bookmarks['Microsoft-Windows-Partition/Diagnostic'] | Should -Be 8
    }

    It 'gives Defender''s detections by their ids (its names are Windows'' language); another provider''s 1116 left out' {
        # As the test machine's Defender gave them for the EICAR test file (trial 38): 1116 found, 1117 quarantined
        $d = @{ 'Product Name' = 'Program antywirusowy Microsoft Defender'; 'Threat ID' = '2147519003'; 'Threat Name' = 'Virus:DOS/EICAR_Test_File'
            'Severity ID' = '5'; 'Severity Name' = 'Poważny'; 'Category ID' = '42'; 'Category Name' = 'Wirus'; 'Source ID' = '3'
            'Process Name' = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; 'Detection User' = 'WM-TEST-PRO\tester'
            'Path' = 'file:_C:\wmtrial\eicar.com'; 'Detection ID' = '{7437A6C0-5E67-4558-8335-BF9E6114A2D2}'; 'Error Code' = '0x00000000' }
        $found = $d.Clone(); $found['Action ID'] = '9'; $found['Action Name'] = 'Nie dotyczy'; $found['Status Code'] = '1'
        $taken = $d.Clone(); $taken['Action ID'] = '2'; $taken['Action Name'] = 'Kwarantanna'; $taken['Status Code'] = '3'; $taken['Remediation User'] = 'NT AUTHORITY\SYSTEM'
        $script:logs['Microsoft-Windows-Windows Defender/Operational'] = @(
            (Ev 1116 297 $found 'Microsoft-Windows-Windows Defender'),
            (Ev 1117 301 $taken 'Microsoft-Windows-Windows Defender'),
            (Ev 1116 302 @{ 'Threat Name' = 'not Defender''s' } 'Some-Other-Provider')
        )
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{ 'Security' = 103; 'System' = 50; 'Microsoft-Windows-Partition/Diagnostic' = 8; 'Microsoft-Windows-Windows Defender/Operational' = 290 }) -Max 500
        $evs = @($r.events)
        $evs.Count | Should -Be 2
        $evs[0].kind | Should -Be 'threat'
        $evs[0].log | Should -Be 'Microsoft-Windows-Windows Defender/Operational'
        $evs[0].id | Should -Be 1116
        $evs[0].fields.threat | Should -Be 'Virus:DOS/EICAR_Test_File'
        $evs[0].fields.severity | Should -Be '5'
        $evs[0].fields.category | Should -Be '42'
        $evs[0].fields.action | Should -Be '9'
        $evs[0].fields.path | Should -Be 'file:_C:\wmtrial\eicar.com'
        $evs[0].fields.user | Should -Be 'WM-TEST-PRO\tester'
        $evs[0].fields.Contains('Severity Name') | Should -BeFalse
        $evs[1].id | Should -Be 1117
        $evs[1].fields.action | Should -Be '2'
        $evs[1].fields.status | Should -Be '3'
        $evs[1].fields.detection | Should -Be $evs[0].fields.detection
        $r.bookmarks['Microsoft-Windows-Windows Defender/Operational'] | Should -Be 302
    }

    It 'gives the events after the bookmarks, only their fields; another group''s change and another bus left out' {
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{ 'Security' = 100; 'System' = 49; 'Microsoft-Windows-Partition/Diagnostic' = 6 }) -Max 500
        $evs = @($r.events)
        # The small logs first
        @($evs | ForEach-Object { $_.kind }) | Should -Be @('service', 'usb', 'admins', 'signin_failed')
        $evs[0].fields.program | Should -Be 'C:\evil.exe'
        $evs[1].fields.serial | Should -Be '1234'
        $evs[1].fields.size | Should -Be '15502147584'
        $evs[1].fields.Contains('PartitionTable') | Should -BeFalse
        $evs[2].fields.action | Should -Be 'added'
        $evs[2].fields.member_sid | Should -Be 'S-1-5-21-1-2-3-1001'
        $evs[2].fields.by | Should -Be 'OFFICE-03\tester'
        $evs[3].fields.account | Should -Be '(not an account)'
        $evs[3].fields.sub_status | Should -Be '0xc0000064'
        $r.bookmarks['Security'] | Should -Be 103
        $r.bookmarks['Microsoft-Windows-Partition/Diagnostic'] | Should -Be 8
        @($r.lost).Count | Should -Be 0
        @($r.renumbered).Count | Should -Be 0
    }

    It 'says the records a log lost since its bookmark, and reads at most Max' {
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{ 'Security' = 90; 'System' = 50; 'Microsoft-Windows-Partition/Diagnostic' = 8 }) -Max 1
        @($r.lost).Count | Should -Be 1
        $r.lost[0].from | Should -Be 91
        $r.lost[0].to | Should -Be 100
        @($r.events).Count | Should -Be 1
        $r.bookmarks['Security'] | Should -Be 101   # the rest at the next read
    }

    It 'reads an empty log, or one not there, from its first event once there is one' {
        $script:logs['Microsoft-Windows-Partition/Diagnostic'] = @()
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{}) -Max 500
        $r.bookmarks['Microsoft-Windows-Partition/Diagnostic'] | Should -Be 0
        $script:logs['Microsoft-Windows-Partition/Diagnostic'] = @((Ev 1006 1 @{ BusType = '7'; Model = 'Stick' }))
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]$r.bookmarks) -Max 500
        @($r.events).Count | Should -Be 1
        $r.events[0].fields.model | Should -Be 'Stick'
    }

    It 'says a log made anew since its bookmark (its records numbered from 1) and reads it from its first' {
        $script:logs['Security'] = @((Ev 4625 2 @{ TargetUserName = '-'; LogonType = '3' }))
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{ 'Security' = 103; 'System' = 50; 'Microsoft-Windows-Partition/Diagnostic' = 8 }) -Max 500
        @($r.renumbered) | Should -Be @('Security')
        @($r.lost).Count | Should -Be 0
        @($r.events).Count | Should -Be 1
        $r.events[0].record | Should -Be 2
        $r.bookmarks['Security'] | Should -Be 2
    }

    It 'reads a log cleared, the Security log''s and another''s; another provider''s 104 left out' {
        $script:logs['Security'] += (Ev 1102 104 @{ SubjectUserSid = 'S-1-5-21-1-2-3-500'; SubjectUserName = 'tester'; SubjectDomainName = 'OFFICE-03'; SubjectLogonId = '0x1' } -Provider 'Microsoft-Windows-Eventlog' -UserData)
        $script:logs['System'] += (Ev 104 51 @{ SubjectUserName = 'tester'; SubjectDomainName = 'OFFICE-03'; Channel = 'Application'; BackupPath = '' } -Provider 'Microsoft-Windows-Eventlog' -UserData)
        $odd = Ev 104 52 @{ Something = 'else' } -Provider 'Microsoft-Windows-Kernel-Power'
        $odd | Add-Member -MemberType ScriptMethod -Name ToXml -Value { throw 'not XML' } -Force   # not read: not counted
        $script:logs['System'] += $odd
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{ 'Security' = 103; 'System' = 50; 'Microsoft-Windows-Partition/Diagnostic' = 8 }) -Max 500
        $evs = @($r.events)
        $evs.Count | Should -Be 2
        $evs[0].kind | Should -Be 'log_cleared'
        $evs[0].fields.log | Should -Be 'Application'
        $evs[0].fields.by | Should -Be 'OFFICE-03\tester'
        $evs[1].fields.log | Should -Be 'Security'
        $evs[1].record | Should -Be 104
        $r.bookmarks['System'] | Should -Be 52
        $r.unread.Count | Should -Be 0
    }

    It 'counts an event that can''t be read, and reads the others' {
        $bad = Ev 4625 104 @{}
        $bad | Add-Member -MemberType ScriptMethod -Name ToXml -Value { throw 'not XML' } -Force
        $script:logs['Security'] += $bad
        $script:logs['Security'] += (Ev 4625 105 @{ TargetUserName = '-'; LogonType = '3' })
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{ 'Security' = 103; 'System' = 50; 'Microsoft-Windows-Partition/Diagnostic' = 8 }) -Max 500
        $r.unread['signin_failed'] | Should -Be 1
        @($r.events).Count | Should -Be 1
        $r.events[0].record | Should -Be 105
        $r.bookmarks['Security'] | Should -Be 105
    }

    It 'fails the read on a query''s error, the bookmarks not moved' {
        Mock Get-WmWinEvent { throw 'The RPC server is unavailable' } -ParameterFilter { $Arguments.LogName -eq 'Security' }
        { Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{ 'Security' = 100 }) -Max 500 } | Should -Throw '*RPC*'
    }
}

Describe 'Get-WmWinEvent' {
    It 'gives nothing for no events, or a log not there' {
        Mock Get-WinEvent { throw 'NoMatchingEventsFound' }
        @(Get-WmWinEvent @{ LogName = 'Security'; MaxEvents = 1 }).Count | Should -Be 0
        Mock Get-WinEvent { throw 'NoMatchingLogsFound' }
        @(Get-WmWinEvent @{ LogName = 'Nope'; MaxEvents = 1 }).Count | Should -Be 0
    }

    It 'passes any other error on' {
        Mock Get-WinEvent { throw 'Attempted to perform an unauthorized operation' }
        { Get-WmWinEvent @{ LogName = 'Security'; MaxEvents = 1 } } | Should -Throw '*unauthorized*'
    }
}
