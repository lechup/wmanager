# wmanager library: windows-update, revision 2
# Windows Update: no automatic restart during working hours, new Windows versions later or as chosen, drivers optional.
#
# Group script: wmanager runs it as SYSTEM once, and again whenever this file changes (a setting below, or a
# newer revision). It sets the Windows Update for Business policies in
# HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate, as Group Policy would; Settings then shows
# "Some settings are managed by your organization". Windows 11 Home ignores the deferrals (active hours work
# everywhere). Removing the script or leaving the group doesn't undo the settings.
$ErrorActionPreference = 'Stop'

# --- Settings -----------------------------------------------------------------------------------------------
$ActiveHoursStart    = 7       # 0-23: Windows doesn't restart for updates from this hour...
$ActiveHoursEnd      = 19      # ...to this one (0-23, at most 18 hours later)
$FeatureDeferralDays = 90      # 0-365: a new Windows version (e.g. 25H2) waits this many days after its release
$QualityDeferralDays = 0       # 0-30: the monthly updates wait this many days (0 = as soon as they are out)
$ExcludeDrivers      = $false  # $true: no drivers from Windows Update (when the vendor's tool updates them)
# The version of Windows to move to and stay on ('' for none: Windows offers new versions after FeatureDeferralDays).
# A rollout (v1.1, requirement 32): the pilot group's copy names the new version (e.g. '25H2'), the other groups'
# copies the one they have (e.g. '24H2'); promoting is setting it in their copies. The feature deferral applies to
# the target too, so a copy that moves to a new version at once sets FeatureDeferralDays to 0.
$TargetVersion       = ''
# The product of TargetVersion: '' the computer's own (Windows 10 or 11, by its build), so a group with both stays on
# each; 'Windows 11' moves a Windows 10 computer to Windows 11 (accepting its licence for the organization).
$TargetProduct       = ''
# ------------------------------------------------------------------------------------------------------------

if ($ActiveHoursStart -notin 0..23 -or $ActiveHoursEnd -notin 0..23) { throw 'ActiveHoursStart and ActiveHoursEnd must be 0-23' }
$span = ($ActiveHoursEnd - $ActiveHoursStart + 24) % 24
if ($span -lt 1 -or $span -gt 18) { throw 'Active hours must last 1 to 18 hours' }
if ($FeatureDeferralDays -notin 0..365) { throw 'FeatureDeferralDays must be 0-365' }
if ($QualityDeferralDays -notin 0..30) { throw 'QualityDeferralDays must be 0-30' }
if ($TargetVersion -and $TargetVersion -cnotmatch '^\d{2}H[12]$') { throw "TargetVersion must be a version as 24H2 or 25H2, or '' for none" }
if ($TargetProduct -cnotin @('', 'Windows 11', 'Windows 10')) { throw "TargetProduct must be '', 'Windows 11' or 'Windows 10'" }
if (-not $TargetProduct) {
    $TargetProduct = 'Windows 10'
    if ([Environment]::OSVersion.Version.Build -ge 22000) { $TargetProduct = 'Windows 11' }
}

# New-Item -Force on an existing key would empty it, so only for a missing one
function Set-Dword {
    param([string]$Key, [string]$Name, [int]$Value)
    if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
    New-ItemProperty -LiteralPath $Key -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}
function Set-Text {
    param([string]$Key, [string]$Name, [string]$Value)
    if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
    New-ItemProperty -LiteralPath $Key -Name $Name -Value $Value -PropertyType String -Force | Out-Null
}

$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
Set-Dword $key 'SetActiveHours' 1
Set-Dword $key 'ActiveHoursStart' $ActiveHoursStart
Set-Dword $key 'ActiveHoursEnd' $ActiveHoursEnd
Set-Dword $key 'DeferFeatureUpdates' ([int]($FeatureDeferralDays -gt 0))
Set-Dword $key 'DeferFeatureUpdatesPeriodInDays' $FeatureDeferralDays
Set-Dword $key 'DeferQualityUpdates' ([int]($QualityDeferralDays -gt 0))
Set-Dword $key 'DeferQualityUpdatesPeriodInDays' $QualityDeferralDays
Set-Dword $key 'ExcludeWUDriversInQualityUpdate' ([int]$ExcludeDrivers)
# Group Policy's "Select the target Feature Update version": the three values together; none when no version is
# chosen (a copy that had one and has none no more lets Windows offer new versions again)
if ($TargetVersion) {
    Set-Dword $key 'TargetReleaseVersion' 1
    Set-Text $key 'TargetReleaseVersionInfo' $TargetVersion
    Set-Text $key 'ProductVersion' $TargetProduct
} else {
    foreach ($name in @('TargetReleaseVersion', 'TargetReleaseVersionInfo', 'ProductVersion')) {
        Remove-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
    }
}

$drivers = 'included'
if ($ExcludeDrivers) { $drivers = 'excluded' }
$target = 'none'
if ($TargetVersion) { $target = "$TargetProduct $TargetVersion" }
Write-Output ('Windows Update: active hours {0}:00-{1}:00, new Windows versions after {2} days, monthly updates after {3} days, drivers {4}, target version {5}.' -f
              $ActiveHoursStart, $ActiveHoursEnd, $FeatureDeferralDays, $QualityDeferralDays, $drivers, $target)
exit 0
