# The restart's notice (v1.1, requirement 34; docs/v1.1.md, decided 2026-12-02), started by wmanager-agent in the
# session of the person signed in, as them (no administrator's rights): a small window on top of the others with the
# time left and the choices, "Restart now" (which asks to confirm: unsaved work is lost), "In 1 hour" (the default:
# Enter postpones), "In 4 hours" and "In the next window", given the agent as this script's exit code (10 to 13), which
# it reads through the process it started, and checks: nothing written that a SYSTEM agent would read. No choice (exit
# 0) is the restart, the agent's at its time; the window can be minimized, not closed, and comes back 5 and 1 minutes
# before; with no deadline given (past it), the postponing isn't offered. A BIOS update (v1.4, part 33d-2) has words of
# its own: its install at the restart (-Bios), done and finishing at it (-Final, the short notice, not postponed), or
# under way (-Installing: no time, no choices, until the agent ends it).
param(
    [string]$RestartAt,                                 # when the agent restarts the computer (UTC, RFC 3339)
    [string]$Deadline,                                  # until when it may be postponed ("" past the deadline)
    [string]$NextWindow,                                # when the next window starts
    [string]$Lang,
    [switch]$Bios,
    [switch]$Final,
    [switch]$Installing,
    [switch]$NoWindow                                   # the functions only (the tests)
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\Lang.ps1')
Initialize-WmLanguage -Lang $Lang -Root $PSScriptRoot

# A time the agent gives (UTC), in the computer's local time; $null for none.
function ConvertFrom-WmStamp {
    param([string]$Stamp)
    if (-not $Stamp) { return $null }
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    return [datetime]::Parse($Stamp, [Globalization.CultureInfo]::InvariantCulture, $styles).ToLocalTime()
}

# The time left as minutes:seconds, never below zero.
function Format-WmLeft {
    param([TimeSpan]$Left)
    if ($Left -lt [TimeSpan]::Zero) { $Left = [TimeSpan]::Zero }
    return ('{0:00}:{1:00}' -f [math]::Floor($Left.TotalMinutes), $Left.Seconds)
}

# A day and time as the person's language writes them.
function Format-WmWhen {
    param([datetime]$When)
    return $When.ToString('ddd d MMM, HH:mm', [Globalization.CultureInfo]::CurrentUICulture)
}

# The exit code that tells the agent a choice (wmanager-agent's noticeChoices).
function Get-WmChoiceCode {
    param([Parameter(Mandatory = $true)][ValidateSet('now', '1h', '4h', 'next')][string]$Choice)
    return @{ 'now' = 10; '1h' = 11; '4h' = 12; 'next' = 13 }[$Choice]
}

# The keys of the notice's words: the restart's reason, and why it can't be postponed.
function Get-WmNoticeKeys {
    param([switch]$Bios, [switch]$Final, [switch]$Installing)
    if ($Installing) { return @{ Text = 'notice.bios_installing'; Until = $null } }
    if ($Final) { return @{ Text = 'notice.bios_final'; Until = 'notice.bios_no_postpone' } }
    if ($Bios) { return @{ Text = 'notice.bios_text'; Until = 'notice.no_postpone' } }
    return @{ Text = 'notice.text'; Until = 'notice.no_postpone' }
}

if ($NoWindow) { return }
if (-not $Installing -and -not $RestartAt) { exit 1 }

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
# (PowerShell's names ignore case: these can't be the parameters' names, which are strings)
$restartTime = ConvertFrom-WmStamp $RestartAt
$deadlineTime = ConvertFrom-WmStamp $Deadline
$nextTime = ConvertFrom-WmStamp $NextWindow
$canPostpone = $null -ne $deadlineTime

$form = New-Object Windows.Forms.Form
$form.Text = Get-WmText 'notice.title'
$form.TopMost = $true
$form.MaximizeBox = $false
$form.FormBorderStyle = [Windows.Forms.FormBorderStyle]::FixedDialog
$form.StartPosition = [Windows.Forms.FormStartPosition]::CenterScreen
$form.AutoSize = $true
$form.AutoSizeMode = [Windows.Forms.AutoSizeMode]::GrowAndShrink
$form.Font = New-Object Drawing.Font('Segoe UI', 10)

$panel = New-Object Windows.Forms.FlowLayoutPanel
$panel.FlowDirection = [Windows.Forms.FlowDirection]::TopDown
$panel.AutoSize = $true
$panel.WrapContents = $false
$panel.Padding = New-Object Windows.Forms.Padding(12)
$form.Controls.Add($panel)

function New-WmLabel {
    param([string]$Text, [switch]$Bold)
    $l = New-Object Windows.Forms.Label
    $l.AutoSize = $true
    $l.MaximumSize = New-Object Drawing.Size(440, 0)
    $l.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 10)
    $l.Text = $Text
    if ($Bold) { $l.Font = New-Object Drawing.Font('Segoe UI', 12, [Drawing.FontStyle]::Bold) }
    $panel.Controls.Add($l)
    return $l
}
$keys = Get-WmNoticeKeys -Bios:$Bios -Final:$Final -Installing:$Installing
if ($Installing) {
    # The install under way: its words only, minimized rather than closed, until the agent ends it
    New-WmLabel (Get-WmText $keys.Text) -Bold | Out-Null
    $form.Add_FormClosing({
        param($sender, $e)
        if ($e.CloseReason -eq [Windows.Forms.CloseReason]::UserClosing) {
            $e.Cancel = $true
            $form.WindowState = [Windows.Forms.FormWindowState]::Minimized
        }
    })
    [Windows.Forms.Application]::Run($form)
    exit 0
}
$left = New-WmLabel (Get-WmText 'notice.left' @(Format-WmLeft ($restartTime - (Get-Date)))) -Bold
New-WmLabel (Get-WmText $keys.Text) | Out-Null
if ($canPostpone) { $until = New-WmLabel (Get-WmText 'notice.deadline' @(Format-WmWhen $deadlineTime)) }
else { $until = New-WmLabel (Get-WmText $keys.Until) }

$buttons = New-Object Windows.Forms.FlowLayoutPanel
$buttons.AutoSize = $true
$buttons.MaximumSize = New-Object Drawing.Size(460, 0)
$panel.Controls.Add($buttons)
function New-WmButton {
    param([string]$Text)
    $b = New-Object Windows.Forms.Button
    $b.AutoSize = $true
    $b.Text = $Text
    $buttons.Controls.Add($b)
    return $b
}

$script:chosen = $false
$script:code = 0   # no choice: the restart at its time
function Select-WmChoice {
    param([string]$Choice)
    $script:code = Get-WmChoiceCode -Choice $Choice
    $script:chosen = $true
    $form.Close()
}
$script:postpone = @()   # the postponing's buttons: off once the deadline passes with the window open
if ($canPostpone) {
    $in1h = New-WmButton (Get-WmText 'notice.1h')
    $in1h.Add_Click({ Select-WmChoice '1h' })
    $in4h = New-WmButton (Get-WmText 'notice.4h')
    $in4h.Add_Click({ Select-WmChoice '4h' })
    $script:postpone = @($in1h, $in4h)
    if ($nextTime) {
        $inNext = New-WmButton (Get-WmText 'notice.next' @(Format-WmWhen $nextTime))
        $inNext.Add_Click({ Select-WmChoice 'next' })
        $script:postpone += $inNext
    }
    $form.AcceptButton = $in1h
    $form.ActiveControl = $in1h
}
$now = New-WmButton (Get-WmText 'notice.now')
$now.Add_Click({
    $answer = [Windows.Forms.MessageBox]::Show($form, (Get-WmText 'notice.confirm'), (Get-WmText 'notice.title'),
        [Windows.Forms.MessageBoxButtons]::YesNo, [Windows.Forms.MessageBoxIcon]::Warning,
        [Windows.Forms.MessageBoxDefaultButton]::Button2)
    if ($answer -eq [Windows.Forms.DialogResult]::Yes) { Select-WmChoice 'now' }
})

# Not closed but by a choice or the time's end: closing it minimizes it
$form.Add_FormClosing({
    param($sender, $e)
    if (-not $script:chosen -and $e.CloseReason -eq [Windows.Forms.CloseReason]::UserClosing) {
        $e.Cancel = $true
        $form.WindowState = [Windows.Forms.FormWindowState]::Minimized
    }
})

# The time left, each second; back on top 5 and 1 minutes before; gone at its end (the agent restarts)
$script:back = @{ 5 = $false; 1 = $false }
$timer = New-Object Windows.Forms.Timer
$timer.Interval = 1000
$timer.Add_Tick({
    $remaining = $restartTime - (Get-Date)
    $left.Text = Get-WmText 'notice.left' @(Format-WmLeft $remaining)
    if ($canPostpone -and (Get-Date) -ge $deadlineTime) {   # past the deadline now: the agent would take none
        $script:canPostpone = $false
        foreach ($b in $script:postpone) { $b.Enabled = $false }
        $form.AcceptButton = $null
        $until.Text = Get-WmText $keys.Until
    }
    foreach ($m in @(5, 1)) {
        if (-not $script:back[$m] -and $remaining.TotalMinutes -le $m) {
            $script:back[$m] = $true
            $form.WindowState = [Windows.Forms.FormWindowState]::Normal
            $form.TopMost = $true
            $form.Activate()
        }
    }
    if ($remaining -le [TimeSpan]::Zero) {
        $script:chosen = $true
        $timer.Stop()
        $form.Close()
    }
})
$timer.Start()
[Windows.Forms.Application]::Run($form)
exit $script:code
