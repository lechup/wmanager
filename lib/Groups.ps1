# The company's state's content without system dependencies: paths, package lists and how they combine, the scripts
# and jobs of a computer's groups, the scripts' declarations (secrets, run as, times, events), computer names.
# Platform-neutral (the tests run on Linux too); lib\Managed.ps1 and lib\Choco.ps1 load it. Needs lib\Lang.ps1
# (New-WmError). Merge-WmRequirements reports through Write-WmManagedNote and Write-WmManagedWarning, which the caller
# defines.
# Tested in tests\Managed.Tests.ps1, tests\Requirements.Tests.ps1 and tests\Groups.Tests.ps1.

function Test-WmComputerName {
    param([string]$Name)
    # NetBIOS: 1-15 characters, letters/digits/hyphen, not all digits, no hyphen at the start or end
    return ($Name -match '^(?![0-9]+$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?$')
}

# A local account name the configuration may give (AdminAccount): up to 20 letters, digits, '.', '-', '_', starting
# with a letter or digit (Windows allows more, but these work in every tool and language)
function Test-WmAccountName {
    param([string]$Name)
    return ($Name -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$' -and $Name -notmatch '\.$')
}

# A path of the state's files: relative, '/' separated, letters, digits, '.', '-', '_' only.
# No '.' or '..' segments, no segment ending with a dot (Windows drops it) and no device names (NUL, COM1...).
function Test-WmManagedPath {
    param([AllowEmptyString()][string]$Path)
    if (-not $Path -or $Path -notmatch '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$') { return $false }
    foreach ($seg in $Path.Split('/')) {
        if ($seg.EndsWith('.')) { return $false }
        if ($seg -match '^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)') { return $false }
    }
    return $true
}

function Test-WmGroupName {
    param([AllowEmptyString()][string]$Name)
    return ($Name -match '^[A-Za-z0-9_-][A-Za-z0-9._-]*$' -and (Test-WmManagedPath $Name))
}

function Get-WmRequirementSpec {
    param($Item)
    return '{0}|{1}|{2}|{3}' -f $Item.Version, $Item.NoUpdate, $Item.Signer, (@($Item.ExtraArgs) -join ' ')
}

# Joins package lists. $Lists: @{ Label; IsGroup; Items } in order, the common list first.
# A group's entry replaces the common list's entry for the same package; when two groups describe the
# same package differently, the first group wins (with a warning).
function Merge-WmRequirements {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Lists)
    $merged = [ordered]@{}
    $from = @{}
    foreach ($l in $Lists) {
        foreach ($r in @($l.Items)) {
            if ($null -eq $r) { continue }
            $key = $r.Name.ToLowerInvariant()
            if (-not $merged.Contains($key)) { $merged[$key] = $r; $from[$key] = $l; continue }
            $prev = $from[$key]
            $takeOver = $l.IsGroup -and -not $prev.IsGroup
            # Compared as they are (ordinal): -eq would take /Lang:PL and /Lang:pl, or a soft hyphen, as the same
            if ([string]::Equals((Get-WmRequirementSpec $merged[$key]), (Get-WmRequirementSpec $r), [StringComparison]::Ordinal)) {
                # Same entry: the package now belongs to the group, so a later group that differs gets the warning
                if ($takeOver) { $from[$key] = $l }
                continue
            }
            if ($takeOver) {
                Write-WmManagedNote -Key 'managed.package_group_replaces' -Arguments @($r.Name, $l.Label)
                $merged[$key] = $r
                $from[$key] = $l
            } else {
                Write-WmManagedWarning -Key 'managed.package_conflict' -Arguments @($r.Name, $prev.Label, $l.Label)
            }
        }
    }
    return ,@($merged.Values)
}

# The .ps1 files directly in $Folder ('/' at the end) of the state's files, sorted by name (ordinal).
function Get-WmManagedScriptPaths {
    param([Parameter(Mandatory = $true)][hashtable]$Files, [Parameter(Mandatory = $true)][string]$Folder)
    $paths = @($Files.Keys | Where-Object {
        $_.StartsWith($Folder, [StringComparison]::OrdinalIgnoreCase) -and
        $_.Substring($Folder.Length) -notmatch '/' -and $_ -match '\.ps1$' })
    $sorted = [string[]]$paths
    [Array]::Sort($sorted, [StringComparer]::OrdinalIgnoreCase)
    return ,$sorted
}

# Scripts of the given groups: groups/<group>/scripts/*.ps1, groups in order, files by name
# (ordinal, so prefix them with numbers: 10-, 20-...).
function Get-WmGroupScripts {
    param([Parameter(Mandatory = $true)][hashtable]$Files, [AllowEmptyCollection()][string[]]$Groups = @())
    $result = @()
    foreach ($g in $Groups) {
        foreach ($p in (Get-WmManagedScriptPaths -Files $Files -Folder "groups/$g/scripts/")) {
            $result += [pscustomobject]@{ Group = $g; Path = $p; Hash = $Files[$p] }
        }
    }
    return ,$result
}

# The scripts in groups/<group>/<folder>/*.ps1 of the given groups, groups in order, files by name. Name (group/file)
# labels their entries in Loki.
function Get-WmGroupFolderScripts {
    param([Parameter(Mandatory = $true)][hashtable]$Files, [AllowEmptyCollection()][string[]]$Groups = @(),
          [Parameter(Mandatory = $true)][string]$Folder)
    $result = @()
    foreach ($g in $Groups) {
        foreach ($p in (Get-WmManagedScriptPaths -Files $Files -Folder "groups/$g/$Folder/")) {
            $base = [IO.Path]::GetFileNameWithoutExtension($p.Substring($p.LastIndexOf('/') + 1))
            $result += [pscustomobject]@{ Group = $g; Path = $p; Hash = $Files[$p]; Name = "$g/$base" }
        }
    }
    return ,$result
}

# Sign-in scripts: groups/<group>/logon/*.ps1, at every sign-in, as the user who signs in (Invoke-Logon.ps1)
function Get-WmGroupLogonScripts {
    param([Parameter(Mandatory = $true)][hashtable]$Files, [AllowEmptyCollection()][string[]]$Groups = @())
    # (not "return (...)": that would unroll the list, which has to stay one object, also when empty)
    Get-WmGroupFolderScripts -Files $Files -Groups $Groups -Folder 'logon'
}

# Startup scripts: groups/<group>/startup/*.ps1, at every start of the computer, as SYSTEM, before anyone signs in
# (Invoke-Startup.ps1)
function Get-WmGroupStartupScripts {
    param([Parameter(Mandatory = $true)][hashtable]$Files, [AllowEmptyCollection()][string[]]$Groups = @())
    Get-WmGroupFolderScripts -Files $Files -Groups $Groups -Folder 'startup'
}

# Event scripts: groups/<group>/events/*.ps1, as SYSTEM when the events they name happen (Invoke-Event.ps1)
function Get-WmGroupEventScripts {
    param([Parameter(Mandatory = $true)][hashtable]$Files, [AllowEmptyCollection()][string[]]$Groups = @())
    Get-WmGroupFolderScripts -Files $Files -Groups $Groups -Folder 'events'
}

# The ready names of events: network (a network connected), wake (back from sleep or hibernation), lock and unlock
# (of any user's session)
$script:WmEventNames = @('network', 'wake', 'lock', 'unlock')

# The events an event script names, in lines "# wmanager-event: <name>" (one of $WmEventNames) or
# "# wmanager-event: <log> <event id> [<source>]" (a log name with spaces in double quotes), one or more, and the
# shortest time between its runs, "# wmanager-event-gap: <minutes>" (5 without the line, 0 = none, at most 1440).
# Events (each Text as written, then Name for a ready name, else Log, Id and Provider) and Gap. Throws without an event,
# on a line it can't read, the same event twice, or a bad or second gap line.
function Get-WmEventSpecs {
    param([AllowEmptyString()][string]$Text)
    $lines = @()
    $gaps = @()
    foreach ($line in ($Text -split "\r?\n")) {
        if ($line -match '^\s*#\s*wmanager-event\s*:(.*)$') { $lines += $Matches[1].Trim() }
        elseif ($line -match '^\s*#\s*wmanager-event-gap\s*:(.*)$') { $gaps += $Matches[1].Trim() }
    }
    if ($lines.Count -eq 0) { throw (New-WmError 'managed.event_none') }
    $events = @()
    $seen = @{}
    foreach ($e in $lines) {
        if ($script:WmEventNames -contains $e) {
            $spec = [pscustomobject]@{ Text = $e; Name = $e.ToLowerInvariant(); Log = ''; Id = 0; Provider = '' }
            $key = $spec.Name
        } elseif ($e -match '^(?:"(?<qlog>[^"''<>&]+)"|(?<log>[^\s"''<>&]+))\s+(?<id>[0-9]{1,5})(?:\s+(?<prov>[^"''<>&]+))?$' -and
                [int]$Matches['id'] -le 65535) {
            $log = if ($Matches['qlog']) { $Matches['qlog'].Trim() } else { $Matches['log'] }
            $spec = [pscustomobject]@{ Text = $e; Name = ''; Log = $log; Id = [int]$Matches['id']; Provider = ([string]$Matches['prov']).Trim() }
            $key = ('{0}|{1}|{2}' -f $spec.Log, $spec.Id, $spec.Provider).ToLowerInvariant()
        } else {
            throw (New-WmError 'managed.event_bad' @($e))
        }
        if ($seen.ContainsKey($key)) { throw (New-WmError 'managed.event_twice' @($e)) }
        $seen[$key] = $true
        $events += $spec
    }
    if ($gaps.Count -gt 1) { throw (New-WmError 'managed.event_gap_twice') }
    $gap = 5
    if ($gaps.Count -eq 1) {
        if ($gaps[0] -notmatch '^[0-9]{1,4}$' -or [int]$gaps[0] -gt 1440) { throw (New-WmError 'managed.event_gap_bad' @($gaps[0])) }
        $gap = [int]$gaps[0]
    }
    return [pscustomobject]@{ Events = $events; Gap = $gap }
}

# Jobs of the given groups: groups/<group>/jobs/hourly|daily|weekly/*.ps1. Name (group/file) labels the
# job's entries in Loki.
function Get-WmGroupJobs {
    param([Parameter(Mandatory = $true)][hashtable]$Files, [AllowEmptyCollection()][string[]]$Groups = @())
    $result = @()
    foreach ($g in $Groups) {
        foreach ($every in @('hourly', 'daily', 'weekly')) {
            foreach ($p in (Get-WmManagedScriptPaths -Files $Files -Folder "groups/$g/jobs/$every/")) {
                $base = [IO.Path]::GetFileNameWithoutExtension($p.Substring($p.LastIndexOf('/') + 1))
                $result += [pscustomobject]@{ Group = $g; Path = $p; Every = $every; Name = "$g/$base"; Hash = $Files[$p] }
            }
        }
    }
    return ,$result
}

# ---------------------------------------------------------------------------
# Secrets for scripts and jobs: Secrets = @{ Name = 'value' } in the company's configuration (on the computer only
# administrators read it). A script or job names the ones it needs in a comment line
#   # wmanager-secrets: ShareUser, SharePassword
# and gets only those, as $env:WMANAGER_SECRET_SHAREUSER... (lib\Managed.ps1).
# ---------------------------------------------------------------------------

# A secret's name: letters, digits and _, starting with a letter, at most 64 characters
function Test-WmSecretName {
    param([string]$Name)
    return ($Name -cmatch '^[A-Za-z][A-Za-z0-9_]{0,63}$')
}

# The secrets a script or job names in its "# wmanager-secrets:" lines (anywhere in the file), each once, as
# written. Throws on a name that isn't one.
function Get-WmScriptSecretNames {
    param([AllowEmptyString()][string]$Text)
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($line in ($Text -split "\r?\n")) {
        if ($line -notmatch '^\s*#\s*wmanager-secrets\s*:(.*)$') { continue }
        foreach ($n in @($Matches[1].Trim() -split '[,\s]+' | Where-Object { $_ })) {
            if (-not (Test-WmSecretName $n)) { throw (New-WmError 'managed.secret_name_bad' @($n)) }
            if (-not ($names | Where-Object { $_ -ieq $n })) { $names.Add($n) }
        }
    }
    return ,$names.ToArray()
}

# Who a script or job runs as: 'system' (the default) or 'user', from a comment line "# wmanager-run-as: user"
# (anywhere in the file). As the user it runs in the session of each signed-in person: a script once per person and
# content, a job on its schedule per person. Throws on another value or on more than one such line.
function Get-WmScriptRunAs {
    param([AllowEmptyString()][string]$Text)
    $found = @(foreach ($line in ($Text -split "\r?\n")) {
        if ($line -match '^\s*#\s*wmanager-run-as\s*:(.*)$') { $Matches[1].Trim() }
    })
    if ($found.Count -eq 0) { return 'system' }
    if ($found.Count -gt 1) { throw (New-WmError 'managed.run_as_twice') }
    if (@('user', 'system') -notcontains $found[0].ToLowerInvariant()) { throw (New-WmError 'managed.run_as_bad' @($found[0])) }
    return $found[0].ToLowerInvariant()
}

# ---------------------------------------------------------------------------
# A time for a daily or weekly job: a comment line "# wmanager-at: 18:00" (every day), "Mon-Fri 18:00" or
# "Mon,Wed,Fri 07:30" in jobs/daily, "Fri 17:00" (one day) in jobs/weekly. The job then runs at that time (the
# wmanager-Jobs task gets it as a trigger), or at the next hour the computer is on when it was off then.
# ---------------------------------------------------------------------------

$script:WmWeekDays = @('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')

# English day names (Mon or Monday, any case), a list (Mon,Wed) or a range (Mon-Fri, also Fri-Mon over the weekend),
# as full names, Monday first; $null for anything else
function ConvertFrom-WmDayList {
    param([string]$Text)
    $index = @{}
    for ($i = 0; $i -lt 7; $i++) { $index[$script:WmWeekDays[$i].Substring(0, 3).ToLowerInvariant()] = $i }
    $pick = New-Object bool[] 7
    foreach ($part in ($Text -split ',')) {
        $ends = @($part.Trim() -split '-')
        if ($ends.Count -gt 2) { return $null }
        $at = @(foreach ($e in $ends) {
            $e = $e.Trim().ToLowerInvariant()
            $key = if ($e.Length -ge 3) { $e.Substring(0, 3) } else { '' }
            if (-not $index.ContainsKey($key) -or -not $script:WmWeekDays[$index[$key]].ToLowerInvariant().StartsWith($e)) { return $null }
            $index[$key]
        })
        $i = $at[0]
        while ($true) { $pick[$i] = $true; if ($i -eq $at[-1]) { break }; $i = ($i + 1) % 7 }
    }
    return @(for ($i = 0; $i -lt 7; $i++) { if ($pick[$i]) { $script:WmWeekDays[$i] } })
}

# The time a job declares: $null without a "# wmanager-at:" line, else Time (HH:mm), Days (full names, Monday first)
# and Text (as written, for the log). $Every: the job's folder. Throws on a line it can't read, a second one, one in an
# hourly job, or a weekly job with other than one day.
function Get-WmJobAt {
    param([AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][string]$Every)
    $found = @(foreach ($line in ($Text -split "\r?\n")) {
        if ($line -match '^\s*#\s*wmanager-at\s*:(.*)$') { $Matches[1].Trim() }
    })
    if ($found.Count -eq 0) { return $null }
    if ($found.Count -gt 1) { throw (New-WmError 'managed.at_twice') }
    $at = $found[0]
    if ($Every -eq 'hourly') { throw (New-WmError 'managed.at_hourly') }
    # Days may have spaces around their commas and dashes ("Mon, Wed, Fri 07:30", "Mon - Fri 18:00")
    if ($at -notmatch '^(?:(?<days>.*\S)\s+)?(?<time>[0-9]{1,2}:[0-9]{2})$') { throw (New-WmError 'managed.at_bad' @($at)) }
    $time = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($Matches['time'], 'H:mm', [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None, [ref]$time)) { throw (New-WmError 'managed.at_bad' @($at)) }
    $days = $script:WmWeekDays
    if ($Matches['days']) {
        $days = ConvertFrom-WmDayList $Matches['days']
        if ($null -eq $days -or $days.Count -eq 0) { throw (New-WmError 'managed.at_bad' @($at)) }
    }
    if ($Every -eq 'weekly' -and (-not $Matches['days'] -or @($days).Count -ne 1)) { throw (New-WmError 'managed.at_weekly_day' @($at)) }
    # In the invariant culture: a culture's own separator (18.00 in Finnish) would break the job's schedule
    return [pscustomobject]@{ Time = $time.ToString('HH:mm', [Globalization.CultureInfo]::InvariantCulture); Days = @($days); Text = $at }
}

# The secrets' values for the scripts: those of the state wmanager-agent applied (Get-WmAgentSecrets, lib\Common.ps1),
# by name; none without the agent.
function Get-WmSecrets {
    param([Parameter(Mandatory = $true)][hashtable]$Config)
    if ((Get-Command Get-WmAgentSecrets -ErrorAction SilentlyContinue) -and (Test-WmAgentMode)) { return (Get-WmAgentSecrets) }
    return @{}
}

# The text with every value replaced by ***, the longest first: what a script prints doesn't put a secret into the
# log or Loki
function Hide-WmSecrets {
    param([AllowEmptyString()][string]$Text, [AllowEmptyCollection()][string[]]$Values = @())
    if (-not $Text) { return $Text }
    foreach ($v in @($Values | Where-Object { $_ } | Sort-Object Length -Descending)) { $Text = $Text.Replace($v, '***') }
    return $Text
}

# Which list a path of the state is: '' for the common choco-reqs.txt, the group for groups/<group>/choco-reqs.txt,
# $null for any other file
function Get-WmListOwner {
    param([string]$Path)
    if ($Path -ieq 'choco-reqs.txt') { return '' }
    if ($Path -match '^groups/([^/]+)/choco-reqs\.txt$') { return $Matches[1] }
    return $null
}

# What a computer gets from the company's state: the common list and its groups' lists merged, the scripts and jobs
# of its groups. $Files: the paths of the state's files; $Lists: '' = the common list, otherwise group -> its parsed
# list; $Groups: the computer's groups, in the order their content runs. A group without files is reported
# (Write-WmManagedWarning) and skipped.
function Resolve-WmComputerContent {
    param([Parameter(Mandatory = $true)][hashtable]$Lists, [Parameter(Mandatory = $true)][hashtable]$Files,
          [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Groups)
    $groups = @($Groups)
    $toMerge = @([pscustomobject]@{ Label = (New-WmText 'managed.common_list'); IsGroup = $false; Items = @($Lists['']) })
    foreach ($g in $groups) {
        $hasFiles = @($Files.Keys | Where-Object { $_.StartsWith("groups/$g/", [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
        if (-not $hasFiles) {
            Write-WmManagedWarning -Key 'managed.group_no_files' -Arguments @($g)
            continue
        }
        if ($Lists.ContainsKey($g)) { $toMerge += [pscustomobject]@{ Label = $g; IsGroup = $true; Items = @($Lists[$g]) } }
    }
    return [pscustomobject]@{
        Groups       = $groups
        Requirements = (Merge-WmRequirements -Lists $toMerge)
        Scripts      = (Get-WmGroupScripts -Files $Files -Groups $groups)
        Jobs         = (Get-WmGroupJobs -Files $Files -Groups $groups)
        LogonScripts = (Get-WmGroupLogonScripts -Files $Files -Groups $groups)
        StartupScripts = (Get-WmGroupStartupScripts -Files $Files -Groups $groups)
        EventScripts = (Get-WmGroupEventScripts -Files $Files -Groups $groups)
    }
}

function Split-WmArgumentString {
    param([AllowEmptyString()][string]$Text)
    $result = @()
    if (-not $Text) { return ,$result }
    foreach ($m in [regex]::Matches($Text, '"[^"]*"|''[^'']*''|\S+')) {
        $v = $m.Value
        if ($v.Length -ge 2 -and $v.StartsWith('"', [StringComparison]::Ordinal) -and $v.EndsWith('"', [StringComparison]::Ordinal)) {
            $v = $v.Substring(1, $v.Length - 2)
        }
        $result += $v
    }
    return ,$result
}

function ConvertFrom-WmRequirements {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)

    $items = @()
    $seen = @{}
    $lineNo = 0
    $Text = $Text.TrimStart([char]0xFEFF)   # BOM from a file downloaded over HTTP
    foreach ($raw in ($Text -split "\r?\n")) {
        $lineNo++
        # comment: # at the start of a line or after whitespace
        $line = ($raw -replace '(^|\s)#.*$', '').Trim()
        if (-not $line) { continue }

        $extra = ''
        $pipe = $line.IndexOf('|', [StringComparison]::Ordinal)
        if ($pipe -ge 0) {
            $extra = $line.Substring($pipe + 1).Trim()
            $line = $line.Substring(0, $pipe).Trim()
        }

        # !signer="Publisher": whose signature vouches for a download whose checksum doesn't match the package
        # (Invoke-WmChocoPackage in Choco.ps1); in quotes (" or ') when the name has spaces
        $signer = $null
        $found = [regex]::Matches($line, '(?:^|\s)!signer=(?:"(?<quoted>[^"]*)"|''(?<single>[^'']*)''|(?<plain>[^\s"'']+))(?=\s|$)')
        if ($found.Count -gt 1) { throw (New-WmError 'choco.line_bad_signer' @($lineNo)) }
        if ($found.Count -eq 1) {
            $g = $found[0].Groups
            $signer = ($g['quoted'].Value + $g['single'].Value + $g['plain'].Value).Trim()
            if (-not $signer) { throw (New-WmError 'choco.line_bad_signer' @($lineNo)) }
            $line = $line.Remove($found[0].Index, $found[0].Length).Trim()
        }

        $tokens = @($line -split '\s+' | Where-Object { $_ })
        if ($tokens.Count -eq 0) { throw (New-WmError 'choco.line_no_package' @($lineNo)) }

        $spec = $tokens[0]
        $name = $spec
        $version = $null
        $at = $spec.IndexOf('@', [StringComparison]::Ordinal)
        if ($at -ge 0) {
            $name = $spec.Substring(0, $at)
            $version = $spec.Substring($at + 1)
        }
        # The checks match case-sensitively and compare ordinally, as the panel does (internal/pkglist): -match would
        # take the Kelvin sign for a K, -ieq a long s for an s
        if ($name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') { throw (New-WmError 'choco.line_bad_name' @($lineNo, $name)) }

        $pinned = $false
        if ($null -ne $version) {
            if ($version.Length -eq 0 -or $version -cmatch '^[Ll][Aa][Tt][Ee][Ss][Tt]$') {
                $version = $null
            } elseif ($version -cmatch '^[0-9][0-9A-Za-z.+-]*$') {
                $pinned = $true
            } else {
                throw (New-WmError 'choco.line_bad_version' @($lineNo, $version, $name))
            }
        }

        $noUpdate = $false
        foreach ($flag in ($tokens | Select-Object -Skip 1)) {
            switch -Regex -CaseSensitive ($flag) {
                '^![Nn][Oo][Uu][Pp][Dd][Aa][Tt][Ee]$' { $noUpdate = $true }
                '^![Ss][Ii][Gg][Nn][Ee][Rr]' { throw (New-WmError 'choco.line_bad_signer' @($lineNo)) }   # e.g. a quote not closed
                default { throw (New-WmError 'choco.line_unknown_option' @($lineNo, $flag)) }
            }
        }

        $key = $name.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { throw (New-WmError 'choco.line_duplicate' @($lineNo, $name, $seen[$key])) }
        $seen[$key] = $lineNo

        $items += [pscustomobject]@{
            Name      = $name
            Version   = $version      # $null = latest
            Pinned    = $pinned
            NoUpdate  = $noUpdate
            Signer    = $signer       # $null = none given (googlechrome has one built in)
            ExtraArgs = (Split-WmArgumentString $extra)
            Line      = $lineNo
        }
    }
    return ,$items
}
