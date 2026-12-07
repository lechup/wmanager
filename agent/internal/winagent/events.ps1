# The security events after the bookmarks (v1.2, requirement 29; trial 26), built into wmanager-agent, only the
# fields each kind names: the local Administrators' changes (4732, 4733 of S-1-5-32-544), failed sign-ins (4625; an
# account name no account the computer knows is masked: a password typed there by mistake), new services (7045), USB
# drives (1006, bus 7). Read as SYSTEM (the Security log is the administrators' only).
$script:WmEventLogs = [ordered]@{ 'Security' = @(4732, 4733, 4625); 'System' = @(7045); 'Microsoft-Windows-Partition/Diagnostic' = @(1006) }
function Get-WmAccountOf([string]$Sid) {
    try { ([Security.Principal.SecurityIdentifier]$Sid).Translate([Security.Principal.NTAccount]).Value } catch { '' }
}
function Get-WmKnownAccount([string]$Domain, [string]$User) {
    if (-not $User -or $User -eq '-') { return $User }
    $name = if ($Domain -and $Domain -ne '-') { "$Domain\$User" } else { $User }
    try { [void]([Security.Principal.NTAccount]$name).Translate([Security.Principal.SecurityIdentifier]); $name } catch { '(not an account)' }
}

# Get-WinEvent, a function of its own for the tests to stand in for.
function Get-WmWinEvent { param([hashtable]$Arguments) Get-WinEvent @Arguments }

# The events after the bookmarks (an object with a record by log; a log without one: read the first time, from now),
# at most Max: the events, the bookmarks after them, and the stretches lost (rolled over since a bookmark).
function Read-WmSecurityEvents {
    param($Bookmarks, [int]$Max = 500)
    $events = New-Object System.Collections.ArrayList
    $marks = @{}
    $lost = New-Object System.Collections.ArrayList
    foreach ($log in $script:WmEventLogs.Keys) {
        $mark = $Bookmarks.$log
        $newest = $null
        try { $newest = Get-WmWinEvent @{ LogName = $log; MaxEvents = 1; ErrorAction = 'Stop' } } catch { }   # empty, or not there
        if ($null -eq $newest) {
            if ($null -ne $mark) { $marks[$log] = [int64]$mark }
            continue
        }
        if ($null -eq $mark) { $marks[$log] = [int64]$newest.RecordId; continue }   # the first read: from now
        $mark = [int64]$mark
        $oldest = [int64](Get-WmWinEvent @{ LogName = $log; MaxEvents = 1; Oldest = $true; ErrorAction = 'Stop' }).RecordId
        if ($oldest -gt $mark + 1) { [void]$lost.Add([ordered]@{ log = $log; from = $mark + 1; to = $oldest - 1 }) }
        $room = $Max - $events.Count
        $last = $mark
        if ($room -gt 0) {
            $ids = ($script:WmEventLogs[$log] | ForEach-Object { "EventID=$_" }) -join ' or '
            $got = @(Get-WmWinEvent @{ LogName = $log; FilterXPath = "*[System[($ids) and EventRecordID > $mark]]"; MaxEvents = $room; Oldest = $true; ErrorAction = 'SilentlyContinue' })
            foreach ($e in $got) {
                $last = [int64]$e.RecordId
                $d = @{}
                foreach ($n in @(([xml]$e.ToXml()).Event.EventData.Data)) { if ($n -and $n.Name) { $d[[string]$n.Name] = [string]$n.'#text' } }
                $kind = ''; $f = [ordered]@{}
                if ($e.Id -in 4732, 4733) {
                    if ($d['TargetSid'] -ne 'S-1-5-32-544') { continue }
                    $kind = 'admins'
                    $member = Get-WmAccountOf $d['MemberSid']
                    if (-not $member) { $member = if ($d['MemberName'] -and $d['MemberName'] -ne '-') { $d['MemberName'] } else { $d['MemberSid'] } }
                    $f.action = if ($e.Id -eq 4732) { 'added' } else { 'removed' }
                    $f.member = $member; $f.member_sid = $d['MemberSid']; $f.by = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"
                } elseif ($e.Id -eq 4625) {
                    $kind = 'signin_failed'
                    $f.account = Get-WmKnownAccount $d['TargetDomainName'] $d['TargetUserName']
                    $f.logon_type = $d['LogonType']; $f.status = $d['Status']; $f.sub_status = $d['SubStatus']
                    $f.address = $d['IpAddress']; $f.process = $d['ProcessName']
                } elseif ($e.Id -eq 7045) {
                    $kind = 'service'
                    $f.name = $d['ServiceName']; $f.program = $d['ImagePath']; $f.account = $d['AccountName']
                } elseif ($e.Id -eq 1006) {
                    if ($d['BusType'] -ne '7') { continue }   # USB only
                    $kind = 'usb'
                    $f.maker = $d['Manufacturer']; $f.model = $d['Model']; $f.serial = $d['SerialNumber']; $f.size = $d['Capacity']; $f.device = $d['ParentId']
                }
                if (-not $kind) { continue }
                $fields = [ordered]@{}
                foreach ($k in $f.Keys) { if ($null -ne $f[$k]) { $fields[$k] = [string]$f[$k] } }
                [void]$events.Add([ordered]@{ kind = $kind; at = $e.TimeCreated.ToUniversalTime().ToString('o'); log = $log; id = $e.Id
                        record = [int64]$e.RecordId; fields = $fields })
            }
            if ($got.Count -lt $room) { $last = [math]::Max($last, [int64]$newest.RecordId) }   # read to its newest
        }
        $marks[$log] = $last
    }
    [ordered]@{ events = @($events); bookmarks = $marks; lost = @($lost) }
}
