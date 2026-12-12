# The security events after the bookmarks (v1.2, requirement 29; trial 26), built into wmanager-agent, only the
# fields each kind names: the local Administrators' changes (4732, 4733 of S-1-5-32-544), failed sign-ins (4625; an
# account name no account the computer knows is masked: a password typed there by mistake), new services (7045), USB
# drives (1006, bus 7), a log cleared (Security 1102, System 104 of another log); and Defender's detections (1116 a
# threat found, 1117 an action taken: v1.3, trial 31, their ids sent, as Windows words their names in its language).
# Read as SYSTEM (the Security log is the administrators' only).
# The small logs first: a flood of failed sign-ins in the Security log doesn't keep the others from their places
$script:WmEventLogs = [ordered]@{ 'System' = @(7045, 104); 'Microsoft-Windows-Partition/Diagnostic' = @(1006); 'Microsoft-Windows-Windows Defender/Operational' = @(1116, 1117); 'Security' = @(4732, 4733, 4625, 1102) }
$script:WmEventKinds = @{ 4732 = 'admins'; 4733 = 'admins'; 4625 = 'signin_failed'; 7045 = 'service'; 1006 = 'usb'; 1102 = 'log_cleared'; 104 = 'log_cleared'; 1116 = 'threat'; 1117 = 'threat' }

# Names looked up once a read (a domain's computer asks its domain controller)
$script:WmNames = @{}
function Get-WmAccountOf([string]$Sid) {
    if (-not $script:WmNames.ContainsKey("sid:$Sid")) {
        $script:WmNames["sid:$Sid"] = try { ([Security.Principal.SecurityIdentifier]$Sid).Translate([Security.Principal.NTAccount]).Value } catch { '' }
    }
    $script:WmNames["sid:$Sid"]
}
function Get-WmKnownAccount([string]$Domain, [string]$User) {
    if (-not $User -or $User -eq '-') { return $User }
    $name = if ($Domain -and $Domain -ne '-') { "$Domain\$User" } else { $User }
    if (-not $script:WmNames.ContainsKey("name:$name")) {
        $script:WmNames["name:$name"] = try { [void]([Security.Principal.NTAccount]$name).Translate([Security.Principal.SecurityIdentifier]); $name } catch { '(not an account)' }
    }
    $script:WmNames["name:$name"]
}

# Get-WinEvent, a function of its own for the tests to stand in for: the events, or none when there are none (an
# empty log, or one not there); any other error is the read's.
function Get-WmWinEvent {
    param([hashtable]$Arguments)
    try {
        Get-WinEvent @Arguments -ErrorAction Stop
    } catch {
        if ([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*' -and [string]$_.FullyQualifiedErrorId -notlike 'NoMatchingLogsFound*') { throw }
    }
}

# An event's kind and fields, or $null for one not of a kind read (another group's change, another bus, another
# provider's 104). Its data: EventData's named items, or UserData's (a log cleared).
function ConvertTo-WmSecurityEvent($e, [string]$Log) {
    # Another provider's 104 left out before its XML is read: one that doesn't read isn't counted as a log cleared
    if ($e.Id -in 1102, 104 -and $e.ProviderName -ne 'Microsoft-Windows-Eventlog') { return $null }
    if ($e.Id -in 1116, 1117 -and $e.ProviderName -ne 'Microsoft-Windows-Windows Defender') { return $null }
    $d = @{}
    $x = [xml]$e.ToXml()
    foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $d[[string]$n.Name] = [string]$n.'#text' } }
    foreach ($n in @($x.SelectNodes("/*[local-name()='Event']/*[local-name()='UserData']/*/*"))) { if ($n) { $d[[string]$n.LocalName] = [string]$n.InnerText } }
    $kind = ''; $f = [ordered]@{}
    if ($e.Id -in 4732, 4733) {
        if ($d['TargetSid'] -ne 'S-1-5-32-544') { return $null }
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
        if ($d['BusType'] -ne '7') { return $null }   # USB only
        $kind = 'usb'
        $f.maker = $d['Manufacturer']; $f.model = $d['Model']; $f.serial = $d['SerialNumber']; $f.size = $d['Capacity']; $f.device = $d['ParentId']
    } elseif ($e.Id -in 1102, 104) {
        $kind = 'log_cleared'
        $f.log = if ($e.Id -eq 1102) { 'Security' } else { $d['Channel'] }
        $f.by = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"
    } elseif ($e.Id -in 1116, 1117) {
        # Defender's names (Severity Name...) are in Windows' language: its ids go, and the server names them
        $kind = 'threat'
        $f.threat = $d['Threat Name']; $f.threat_id = $d['Threat ID']; $f.severity = $d['Severity ID']; $f.category = $d['Category ID']
        $f.source = $d['Source ID']; $f.process = $d['Process Name']; $f.user = $d['Detection User']; $f.path = $d['Path']
        $f.action = $d['Action ID']; $f.status = $d['Status Code']; $f.detection = $d['Detection ID']; $f.error = $d['Error Code']
    } else {
        return $null
    }
    $fields = [ordered]@{}
    foreach ($k in $f.Keys) { if ($null -ne $f[$k]) { $fields[$k] = [string]$f[$k] } }
    [ordered]@{ kind = $kind; at = $e.TimeCreated.ToUniversalTime().ToString('o'); log = $Log; id = $e.Id; record = [int64]$e.RecordId; fields = $fields }
}

# The events after the bookmarks (an object with a record by log; a log without one: read the first time, from now;
# an empty log or one not there: from its first event), at most Max: the events, the bookmarks after them, the
# stretches lost (rolled over, or cleared, since a bookmark: Windows keeps numbering a cleared log's records), the
# logs numbered anew since (made anew: their newest record before the bookmark; read from their first), and the
# events that couldn't be read, counted by kind.
function Read-WmSecurityEvents {
    param($Bookmarks, [int]$Max = 500)
    $script:WmNames = @{}
    $events = New-Object System.Collections.ArrayList
    $marks = @{}
    $lost = New-Object System.Collections.ArrayList
    $renumbered = New-Object System.Collections.ArrayList
    $unread = @{}
    foreach ($log in $script:WmEventLogs.Keys) {
        $mark = $Bookmarks.$log
        $newest = Get-WmWinEvent @{ LogName = $log; MaxEvents = 1 }
        if ($null -eq $newest) {
            $marks[$log] = if ($null -ne $mark) { [int64]$mark } else { [int64]0 }   # its first event, when it comes, is read
            continue
        }
        if ($null -eq $mark) { $marks[$log] = [int64]$newest.RecordId; continue }   # the first read: from now
        $mark = [int64]$mark
        if ([int64]$newest.RecordId -lt $mark) {
            # Made anew since (its file removed: an attacker's step, too): its records numbered anew, read from its first
            [void]$renumbered.Add($log)
            $mark = 0
        } else {
            $oldest = [int64](Get-WmWinEvent @{ LogName = $log; MaxEvents = 1; Oldest = $true }).RecordId
            if ($oldest -gt $mark + 1) { [void]$lost.Add([ordered]@{ log = $log; from = $mark + 1; to = $oldest - 1 }) }
        }
        $room = $Max - $events.Count
        $last = $mark
        if ($room -gt 0) {
            $ids = ($script:WmEventLogs[$log] | ForEach-Object { "EventID=$_" }) -join ' or '
            $got = @(Get-WmWinEvent @{ LogName = $log; FilterXPath = "*[System[($ids) and EventRecordID > $mark]]"; MaxEvents = $room; Oldest = $true })
            foreach ($e in $got) {
                $last = [int64]$e.RecordId
                try {
                    $ev = ConvertTo-WmSecurityEvent $e $log
                    if ($ev) { [void]$events.Add($ev) }
                } catch {
                    # One that can't be read doesn't stop the others: counted
                    $k = $script:WmEventKinds[[int]$e.Id]
                    if ($k) { $unread[$k] = 1 + [int]$unread[$k] }
                }
            }
            if ($got.Count -lt $room) { $last = [math]::Max($last, [int64]$newest.RecordId) }   # read to its newest
        }
        $marks[$log] = $last
    }
    [ordered]@{ events = @($events); bookmarks = $marks; lost = @($lost); renumbered = @($renumbered); unread = $unread }
}
