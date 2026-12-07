# Tests for reading the security events (agent/internal/winagent/events.ps1, built into wmanager-agent; v1.2
# requirement 29), against event logs kept in memory: Windows' own is the VM test's. To run (Pester 5):
#   Invoke-Pester .\tests\Events.Tests.ps1

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'agent\internal\winagent\events.ps1')
    # An event as Get-WinEvent gives it: its id, record, time, and XML with its data
    function script:Ev([int]$Id, [int64]$Record, [hashtable]$Data) {
        $xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>" +
            (($Data.GetEnumerator() | ForEach-Object { "<Data Name='$($_.Key)'>$([Security.SecurityElement]::Escape([string]$_.Value))</Data>" }) -join '') +
            '</EventData></Event>'
        $e = [pscustomobject]@{ Id = $Id; RecordId = $Record; TimeCreated = [datetime]'2026-12-07T10:00:00Z'; Xml = $xml }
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
            $all = @($script:logs[$Arguments.LogName])
            if ($all.Count -eq 0) { throw 'No events were found' }
            if ($Arguments.FilterXPath) {
                $after = [int64]([regex]::Match($Arguments.FilterXPath, 'EventRecordID > (\d+)').Groups[1].Value)
                return @($all | Where-Object { $_.RecordId -gt $after } | Select-Object -First $Arguments.MaxEvents)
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

    It 'gives the events after the bookmarks, only their fields; another group''s change and another bus left out' {
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{ 'Security' = 100; 'System' = 49; 'Microsoft-Windows-Partition/Diagnostic' = 6 }) -Max 500
        $evs = @($r.events)
        @($evs | ForEach-Object { $_.kind }) | Should -Be @('admins', 'signin_failed', 'service', 'usb')
        $evs[0].fields.action | Should -Be 'added'
        $evs[0].fields.member_sid | Should -Be 'S-1-5-21-1-2-3-1001'
        $evs[0].fields.by | Should -Be 'OFFICE-03\tester'
        $evs[1].fields.account | Should -Be '(not an account)'
        $evs[1].fields.sub_status | Should -Be '0xc0000064'
        $evs[2].fields.program | Should -Be 'C:\evil.exe'
        $evs[3].fields.serial | Should -Be '1234'
        $evs[3].fields.size | Should -Be '15502147584'
        $evs[3].fields.Contains('PartitionTable') | Should -BeFalse
        $r.bookmarks['Security'] | Should -Be 103
        $r.bookmarks['Microsoft-Windows-Partition/Diagnostic'] | Should -Be 8
        @($r.lost).Count | Should -Be 0
    }

    It 'says the records a log lost since its bookmark, and reads at most Max' {
        $r = Read-WmSecurityEvents -Bookmarks ([pscustomobject]@{ 'Security' = 90; 'System' = 50; 'Microsoft-Windows-Partition/Diagnostic' = 8 }) -Max 1
        @($r.lost).Count | Should -Be 1
        $r.lost[0].from | Should -Be 91
        $r.lost[0].to | Should -Be 100
        @($r.events).Count | Should -Be 1
        $r.bookmarks['Security'] | Should -Be 101   # the rest at the next read
    }
}
